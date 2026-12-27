import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** Absolute path to the matrix-protector project root. */
export function projectRoot() {
  return path.resolve(HERE, '..', '..');
}

/** Per-user, private data directory. Override with MATRIX_PROTECTOR_HOME. */
export function appDataDir(env = process.env) {
  if (env.MATRIX_PROTECTOR_HOME) {
    return path.resolve(env.MATRIX_PROTECTOR_HOME);
  }
  const home = os.homedir();
  if (process.platform === 'darwin') {
    return path.join(home, 'Library', 'Application Support', 'Matrix Protector');
  }
  if (process.platform === 'win32') {
    const base = env.LOCALAPPDATA || env.APPDATA || path.join(home, 'AppData', 'Local');
    return path.join(base, 'Matrix Protector');
  }
  const base = env.XDG_DATA_HOME || path.join(home, '.local', 'share');
  return path.join(base, 'matrix-protector');
}

export function extensionDir() {
  return path.join(projectRoot(), 'extension');
}

export function brandDir() {
  return path.join(projectRoot(), 'assets', 'brand');
}
