import { inspectPackage, command } from './package-layout.mjs';

if (process.platform !== 'darwin') throw new Error('Package on macOS.');
const { manifest, bundle, binary } = inspectPackage();
command('/usr/bin/python3', ['scripts/verify-bundle.py', '--release', bundle]);
if (command(binary, ['--version']).stdout.trim() !== manifest.version) throw new Error('Native/npm versions differ.');
console.log(`Bundle layout ready for ${manifest.name}@${manifest.version}; signing and release approval are separate checks.`);
