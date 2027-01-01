/**
 * Verbosity-aware logger
 */

let verboseMode = false;
let logToStderr = false;

export function setVerbose(v: boolean): void {
  verboseMode = v;
}

export function setLogToStderr(v: boolean): void {
  logToStderr = v;
}

function write(msg: string): void {
  if (logToStderr) console.error(msg);
  else console.log(msg);
}

export function info(msg: string): void {
  write(msg);
}

export function verbose(msg: string): void {
  if (verboseMode) write(msg);
}

export function warn(msg: string): void {
  console.error(`[!] ${msg}`);
}

export function error(msg: string): void {
  console.error(`[ERROR] ${msg}`);
}
