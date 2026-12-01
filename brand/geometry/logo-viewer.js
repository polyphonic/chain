import * as THREE from 'three';
import {OrbitControls} from './vendor/OrbitControls.js';

// Presentation of the current plate construction; no geometry changes at runtime.
export async function createLogoViewer(stage, {onStatus = () => {}} = {}) {
  const renderer = new THREE.WebGLRenderer({antialias:true, alpha:false, powerPreference:'low-power'});
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setClearColor(0x000000);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.05;
  const canvas = renderer.domElement;
  canvas.tabIndex = 0;
  canvas.setAttribute('role','img');
  canvas.setAttribute('aria-label','Interactive Chain link. Drag to rotate, use arrow keys to turn, and Home to reset.');
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(29,1,.1,250);
  camera.position.set(0,0,70);
  const controls = new OrbitControls(camera,canvas);
  controls.enablePan = false;
  controls.enableZoom = false;
  controls.enableDamping = false;
  controls.rotateSpeed = .6;
  // Local studio reflection cards: no network HDRI, tracking or external dependency.
  const studio = new THREE.Scene();
  studio.background = new THREE.Color(.12,.12,.12);
  function card(x,y,z,w,h,intensity,roll=0) {
    const panel = new THREE.Mesh(new THREE.PlaneGeometry(w,h), new THREE.MeshBasicMaterial({color:new THREE.Color().setScalar(intensity),side:THREE.DoubleSide}));
    panel.position.set(x,y,z);panel.lookAt(0,0,0);panel.rotateZ(roll);studio.add(panel);
  }
  card(-5,10,24,24,22,2.8,-.24);
  card(15,-5,24,28,28,.65,0);
  card(0,5,-24,35,35,.7,0);
  const pmrem = new THREE.PMREMGenerator(renderer);
  const environment = pmrem.fromScene(studio,.035, .1, 100);
  scene.environment = environment.texture;
  pmrem.dispose();
  studio.traverse(object => {if (object.isMesh) {object.geometry.dispose();object.material.dispose();}});
  const response = await fetch(new URL('./current/mesh.json', import.meta.url));
  if (!response.ok) {renderer.dispose();environment.dispose();throw new Error('The 3D link could not load.');}
  const data = await response.json();
  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute('position',new THREE.Float32BufferAttribute(data.positions,3));
  geometry.setAttribute('normal',new THREE.Float32BufferAttribute(data.normals,3));
  if (data.indices) geometry.setIndex(data.indices);
  geometry.computeBoundingSphere();
  // Symmetric recess shading supplies the local occlusion absent from an environment map.
  const colors = new Float32Array(data.positions.length);
  for (let i=0;i<data.positions.length;i+=3) {
    const depth = Math.abs(data.positions[i+2]);
    const visibility = .65 + .35 * THREE.MathUtils.smoothstep(depth,.15,.85);
    for (let j=0;j<3;j++) colors[i+j] = visibility;
  }
  geometry.setAttribute('color',new THREE.BufferAttribute(colors,3));
  const material = new THREE.MeshPhysicalMaterial({color:0xf5c95e, metalness:1, roughness:.14, envMapIntensity:1.0, vertexColors:true, clearcoat:0});
  // Rounded contacts use real geometry and analytic surface normals.
  const link = new THREE.Mesh(geometry,material);
  scene.add(link);
  let active=true, visible=true, disposed=false;
  function render(){if(active&&visible&&!document.hidden&&!disposed)renderer.render(scene,camera);}
  function resize(){const w=stage.clientWidth,h=stage.clientHeight;if(!w||!h)return;const aspect=w/h;const vertical=Math.max(22,22/aspect);camera.aspect=aspect;camera.fov=2*Math.atan(vertical/70)*180/Math.PI;camera.updateProjectionMatrix();renderer.setSize(w,h);render();}
  function reset(){link.rotation.set(0,0,0);camera.up.set(0,1,0);camera.position.set(0,0,70);controls.target.set(0,0,0);controls.update();render();}
  function onKey(event){if(!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Home'].includes(event.key))return;event.preventDefault();if(event.key==='Home')reset();else{const step=Math.PI/18;link.rotation.y+=event.key==='ArrowLeft'?-step:event.key==='ArrowRight'?step:0;link.rotation.x+=event.key==='ArrowUp'?-step:event.key==='ArrowDown'?step:0;render();}}
  controls.addEventListener('change',render);
  canvas.addEventListener('keydown',onKey);
  document.addEventListener('visibilitychange',render);
  canvas.addEventListener('webglcontextlost',event=>{event.preventDefault();active=false;canvas.hidden=true;const poster=stage.querySelector('.hero-poster');if(poster)poster.hidden=false;onStatus('3D paused. Still image shown.');});
  canvas.addEventListener('webglcontextrestored',()=>{onStatus('3D is available again. Choose Still image, then Rotate logo to resume.');});
  const observer = new ResizeObserver(resize);
  observer.observe(stage);
  const intersection = new IntersectionObserver(entries=>{visible=entries[0].isIntersecting;render();});
  intersection.observe(stage);
  stage.prepend(canvas);
  resize();reset();
  onStatus('3D logo ready. Drag or use arrow keys to rotate.');
  return {
    reset,
    setSilver(silver){material.color.setHex(silver?0xdce1eb:0xf5c95e);material.roughness=silver?.19:.14;render();},
    pause(){active=false;canvas.hidden=true;},
    resume(){active=true;canvas.hidden=false;resize();render();},
    dispose(){disposed=true;observer.disconnect();intersection.disconnect();document.removeEventListener('visibilitychange',render);controls.dispose();geometry.dispose();material.dispose();environment.dispose();renderer.dispose();canvas.remove();}
  };
}
