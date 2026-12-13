import type { Level, PlayResult } from "./types";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

async function call<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 429) {
    throw new ApiError("Slow down: you are being rate limited.", 429);
  }
  if (!response.ok) {
    throw new ApiError(`Request failed (${response.status}).`, response.status);
  }
  return (await response.json()) as T;
}

let sessionId = "";

export const fetchLevels = (): Promise<Level[]> => call<Level[]>("/api/levels");

export async function play(level: number, payload: string): Promise<PlayResult> {
  for (let tries = 0; tries < 2; tries++) {
    if (!sessionId) {
      sessionId = (await call<{ session_id: string }>("/api/session", {})).session_id;
    }
    try {
      return await call<PlayResult>("/api/play", { session_id: sessionId, level, payload });
    } catch (error) {
      // An expired session: start a fresh one and retry once.
      if (error instanceof ApiError && error.status === 404) {
        sessionId = "";
        continue;
      }
      throw error;
    }
  }
  throw new ApiError("Could not start a session.", 404);
}
