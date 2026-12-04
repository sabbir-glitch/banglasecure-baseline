import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { TextDecoder, TextEncoder } from "node:util";
import { afterEach, vi } from "vitest";

Object.assign(globalThis, { TextDecoder, TextEncoder });

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
