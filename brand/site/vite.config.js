import {defineConfig} from 'vite';
export default defineConfig({base:'./',build:{assetsDir:'guide-app',target:'es2022',outDir:'dist',emptyOutDir:true},publicDir:false});
