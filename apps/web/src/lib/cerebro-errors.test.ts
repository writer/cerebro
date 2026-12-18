import { describe, expect, it } from "vitest";

import { isApiUnavailableError, productErrorCopy } from "./cerebro-errors";

describe("cerebro error classification", () => {
  it("recognizes unavailable API failures", () => {
    expect(isApiUnavailableError("Cerebro request failed (502)")).toBe(true);
    expect(isApiUnavailableError("Unable to reach Cerebro API")).toBe(true);
    expect(isApiUnavailableError("request timed out")).toBe(true);
    expect(isApiUnavailableError("fetch failed")).toBe(true);
  });

  it("leaves validation errors as hard errors", () => {
    expect(isApiUnavailableError("Cerebro request failed (400)")).toBe(false);
    expect(isApiUnavailableError("Connector source was not found.")).toBe(false);
    expect(isApiUnavailableError(null)).toBe(false);
  });

  it("names the failed request, its status, and the server reason", () => {
    expect(productErrorCopy("Cerebro request failed (404) for /v1/source-runtimes/health?limit=500 after 52ms: not found")).toBe(
      "This view could not load. /v1/source-runtimes/health returned 404: not found.",
    );
    expect(productErrorCopy("Cerebro request failed (500) for /connector-definitions", "Custom integrations could not load.")).toBe(
      "Custom integrations could not load. /connector-definitions returned 500.",
    );
    expect(productErrorCopy("Cerebro request failed (400): bad filter")).toBe("This view could not load. The request returned 400: bad filter.");
  });

  it("only replaces OpenAPI resource metadata failures", () => {
    expect(productErrorCopy("OpenAPI fetch failed (502)")).toBe("API resource metadata could not load.");
    expect(productErrorCopy("Resource metadata could not load")).toBe("API resource metadata could not load.");
    expect(productErrorCopy("Resource quota exceeded")).toBe("Resource quota exceeded");
    expect(productErrorCopy("Resource URN is invalid")).toBe("Resource URN is invalid");
  });
});
