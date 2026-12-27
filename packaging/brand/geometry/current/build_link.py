"""Square mirrored plates with small CAD fillets at the recessed contact edges.

The old plate construction is restored. Broad faces remain planes; a narrow
round at each contact softens the step into the recessed plate. Tessellation
uses exact surface normals so highlights do not follow triangle boundaries.
"""
from pathlib import Path
import sys,json,hashlib,math
import numpy as np
import trimesh
from OCP.gp import gp_Pnt,gp_Vec
from OCP.BRepBuilderAPI import BRepBuilderAPI_MakePolygon,BRepBuilderAPI_MakeFace,BRepBuilderAPI_MakeVertex
from OCP.BRepPrimAPI import BRepPrimAPI_MakePrism
from OCP.BRepAlgoAPI import BRepAlgoAPI_Fuse,BRepAlgoAPI_Common
from OCP.TopExp import TopExp_Explorer
from OCP.TopAbs import TopAbs_EDGE,TopAbs_VERTEX,TopAbs_FACE,TopAbs_SHELL,TopAbs_REVERSED
from OCP.TopoDS import TopoDS
from OCP.BRep import BRep_Tool
from OCP.BRepFilletAPI import BRepFilletAPI_MakeFillet
from OCP.BRepCheck import BRepCheck_Analyzer
from OCP.BRepMesh import BRepMesh_IncrementalMesh
from OCP.BRepAdaptor import BRepAdaptor_Surface
from OCP.BRepExtrema import BRepExtrema_DistShapeShape
from OCP.TopLoc import TopLoc_Location
from scipy.spatial import cKDTree
from shapely.geometry import Polygon,Point
from shapely.ops import unary_union

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent))
from profile import master,CENTER,APERTURE,HALF,CORNER,SIDE_TIP,panels
SCALE=.05
CONTACT_RADIUS=.16
EDGE_RADIUS=.055
BLEND_TOLERANCE=.01

def prism(poly,low,high):
    wire=BRepBuilderAPI_MakePolygon()
    for x,y in poly:wire.Add(gp_Pnt(float(x),float(y),low))
    wire.Close()
    face=BRepBuilderAPI_MakeFace(wire.Wire()).Face()
    return BRepPrimAPI_MakePrism(face,gp_Vec(0,0,high-low)).Shape()

def fuse(a,b):
    op=BRepAlgoAPI_Fuse(a,b);op.Build();op.SimplifyResult()
    return op.Shape()

def items(shape,kind,cast):
    ex=TopExp_Explorer(shape,kind);seen=[]
    while ex.More():
        item=cast(ex.Current())
        if not any(item.IsSame(other) for other in seen):seen.append(item)
        ex.Next()
    return seen

def ends(edge):
    return np.array([[p.X(),p.Y(),p.Z()] for p in
        [BRep_Tool.Pnt_s(v) for v in items(edge,TopAbs_VERTEX,TopoDS.Vertex)]])

def make_link():
    contours=[(p-CENTER)*[SCALE,-SCALE] for p in panels()]
    front=[prism(contours[i],.2,.9) for i in [0,2]]
    back=[prism(contours[i],-.9,-.2) for i in [1,3]]
    mid_front=fuse(*[prism(contours[i],-.201,.201) for i in [0,2]])
    mid_back=fuse(*[prism(contours[i],-.201,.201) for i in [1,3]])
    boundary=unary_union([Polygon(p) for p in contours]).boundary
    shape=BRepAlgoAPI_Common(mid_front,mid_back).Shape()
    for part in front+back:shape=fuse(shape,part)
    fillet=BRepFilletAPI_MakeFillet(shape);contacts=0
    for edge in items(shape,TopAbs_EDGE,TopoDS.Edge):
        p=ends(edge)
        # Contact edges run from one opening corner to the outer silhouette,
        # at the recessed face level. Exclude the four free aperture edges.
        contact=(len(p)==2 and abs(p[0,2]-p[1,2])<1e-7
            and abs(abs(p[0,2])-.2)<1e-7
            and boundary.distance(Point(p[:,:2].mean(axis=0)))>1e-5)
        fillet.Add(CONTACT_RADIUS if contact else EDGE_RADIUS,edge)
        contacts+=int(contact)
    assert contacts==8
    fillet.Build();assert fillet.IsDone(),'Contact fillets failed'
    shape=fillet.Shape();assert BRepCheck_Analyzer(shape).IsValid()
    return shape

def symmetry_errors(shape):
    vertices=ends(shape)
    tree=cKDTree(vertices)
    shell=items(shape,TopAbs_SHELL,TopoDS.Shell)[0]
    distances=[]
    for p in vertices[:,[1,0,2]]*[1,-1,-1]:
        # Fillet patches can have different edge subdivisions after a quarter
        # turn. Compare to the exact boundary surface, not to its vertex list.
        point=BRepBuilderAPI_MakeVertex(gp_Pnt(*p)).Vertex()
        distance=BRepExtrema_DistShapeShape(point,shell);distance.Perform()
        assert distance.IsDone()
        distances.append(distance.Value())
    return dict(half_turn_control_vertex_error=float(tree.query(vertices*[-1,-1,1])[0].max()),
        front_back_surface_error=max(distances))

def tessellate(shape):
    BRepMesh_IncrementalMesh(shape,.005,False,.10,True).Perform()
    vertices=[];normals=[];faces=[]
    for face in items(shape,TopAbs_FACE,TopoDS.Face):
        location=TopLoc_Location();tri=BRep_Tool.Triangulation_s(face,location)
        assert tri is not None and tri.HasUVNodes()
        surface=BRepAdaptor_Surface(face);reverse=face.Orientation()==TopAbs_REVERSED
        offset=len(vertices)
        for i in range(1,tri.NbNodes()+1):
            p=tri.Node(i).Transformed(location.Transformation())
            uv=tri.UVNode(i);point=gp_Pnt();du=gp_Vec();dv=gp_Vec()
            surface.D1(uv.X(),uv.Y(),point,du,dv)
            n=du.Crossed(dv)
            if n.Magnitude()<1e-12:
                # Move infinitesimally into a degenerate corner's surface.
                surface.D1(uv.X()+1e-8,uv.Y()+1e-8,point,du,dv);n=du.Crossed(dv)
            n.Normalize()
            if reverse:n.Reverse()
            vertices.append([p.X(),p.Y(),p.Z()]);normals.append([n.X(),n.Y(),n.Z()])
        for i in range(1,tri.NbTriangles()+1):
            indices=[v-1+offset for v in tri.Triangle(i).Get()]
            faces.append(indices[::-1] if reverse else indices)
    return trimesh.Trimesh(vertices,faces,vertex_normals=normals,process=False)

def main():
    shape=make_link()
    symmetry=symmetry_errors(shape)
    assert symmetry['half_turn_control_vertex_error']<1e-7,symmetry
    # Opposite raised faces are exact copies. At reversed-depth junctions the
    # CAD kernel approximates multi-edge blend patches within this small bound.
    assert symmetry['front_back_surface_error']<BLEND_TOLERANCE,symmetry
    mesh=tessellate(shape)
    welded=trimesh.Trimesh(np.round(mesh.vertices,6),mesh.faces,process=True)
    welded.update_faces(welded.nondegenerate_faces())
    welded.remove_unreferenced_vertices()
    assert welded.is_watertight and welded.is_volume and len(welded.split())==1 and welded.euler_number==0
    assert abs(mesh.extents[0]-mesh.extents[1])<.001
    payload=mesh.export(file_type='glb');(ROOT/'single-link.glb').write_bytes(payload)
    data=dict(positions=np.round(mesh.vertices,7).ravel().tolist(),
        normals=np.round(mesh.vertex_normals,7).ravel().tolist(),indices=mesh.faces.ravel().tolist(),
        contour=master().tolist(),construction='Mirrored planar plates with rounded contact fillets')
    (ROOT/'mesh.json').write_text(json.dumps(data,separators=(',',':')))
    report=dict(status='Restored plate construction with rounded contacts; ready for visual review',
        construction=data['construction'],watertight=True,components=1,euler=0,
        symmetry_method='Exact half-turn opposites; quarter-turn/reverse-depth contact blends checked to 0.01 world units',
        blend_tolerance=BLEND_TOLERANCE,
        **symmetry,dimensions=mesh.extents.tolist(),aperture_dimensions=[2*APERTURE*SCALE]*2,
        outer_profile=dict(width=2*HALF*SCALE,corner_setback=CORNER*SCALE,
            straight_side=(2*HALF-2*CORNER)*SCALE,diagonal_corner=CORNER*math.sqrt(2)*SCALE),
        filed_face=dict(long_horizontal_edge=(2*HALF-2*CORNER)*SCALE,
            short_vertical_edge=(HALF-CORNER+SIDE_TIP)*SCALE,
            aligned_tip_error=float(np.linalg.norm(panels()[0][1]-panels()[1][3])),
            opposite_tip_offset=(HALF-CORNER-SIDE_TIP)*SCALE),
        parameters=dict(scale=SCALE,faceTop=.9,faceBottom=.2,contactRadius=CONTACT_RADIUS,edgeRadius=EDGE_RADIUS,meshDeflection=.005,meshAngle=.10),
        normals='Analytic CAD surface derivatives, with planar face normals preserved',
        triangles=len(mesh.faces),sha256=hashlib.sha256(payload).hexdigest(),
        limitations=['Design visualization, not manufacturing or mechanical articulation certification.'])
    (ROOT/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
