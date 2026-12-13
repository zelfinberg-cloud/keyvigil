/** Error raised for any protocol-level violation. The code is stable and machine-readable. */
export class KvError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "KvError";
    this.code = code;
  }
}
