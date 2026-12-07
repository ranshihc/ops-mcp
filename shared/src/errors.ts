import type { Status } from './result.ts';

/** An expected refusal or failure; becomes a result with this status and reason code, never a stack trace. */
export class ToolError extends Error {
  readonly status: Status;
  readonly code: string;
  constructor(status: Status, code: string, message: string) {
    super(message);
    this.name = 'ToolError';
    this.status = status;
    this.code = code;
  }
}
