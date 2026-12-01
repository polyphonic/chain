"""Irregular filed faces: one aligned tip and one offset tip per raised face."""
import numpy as np
CENTER = np.array([355.,273.])
HALF = 245.
CORNER = 98.
SIDE_TIP = 55.
# The approved art has a long horizontal edge and a shorter vertical edge.
# B meets the next recessed panel's D corner exactly. C lands partway along
# the other recessed panel's outside edge, not on its corner. Opposites use
# a half-turn; the recessed pair is a quarter-turn of the same irregular face.
def master():
    return CENTER + np.array([
        [-HALF+CORNER,-HALF],
        [HALF-CORNER,-HALF],
        [-HALF,SIDE_TIP],
        [-HALF,-HALF+CORNER],
    ])

def turn(points, quarters):
    rotation = np.array([[0.,-1.],[1.,0.]])
    return (points-CENTER) @ np.linalg.matrix_power(rotation, quarters).T + CENTER

def panels():
    return [turn(master(), i) for i in range(4)]

def aperture():
    # Intersect the two neighboring long edges. Rotating this point constructs
    # the four exact corners of the square opening without stretching it.
    p=master()-CENTER
    edge=p[2]-p[1]
    normal=np.array([edge[1],-edge[0]])
    other=np.array([-normal[1],normal[0]])
    point=np.linalg.solve(np.array([normal,other]),[normal@p[1]]*2)+CENTER
    return np.array([turn(np.array([point]),i)[0] for i in range(4)])

APERTURE = float(np.max(np.abs(aperture()-CENTER)))
FACE = 'M'+'L'.join(f'{x:g} {y:g}' for x,y in master())+'Z'
