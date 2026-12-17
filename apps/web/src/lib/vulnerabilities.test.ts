import { describe, expect, it } from "vitest";

import {
  observationContextLine,
  parseListParam,
  parseTriState,
  safeExternalURL,
  scannerOptions,
  serializeListParam,
  vulnerabilityObservationPath,
  vulnerabilityObservationsPath,
  type VulnerabilityObservation,
} from "./vulnerabilities";

const base: VulnerabilityObservation = {
  id: "o-1", profile_id: "p", source_id: "s", source_record_id: "r", correlation_key: "k", format: "generic",
  title: "Finding", class: "package", severity: "high", status: "open", asset: {},
  observed_at: "2026-01-15T12:00:00.000Z", ingested_at: "2026-01-15T12:00:00.000Z",
};
const emptyFilters = { tenantID: "", sourceID: "", severity: "", status: "", query: "" };

describe("vulnerabilityObservationsPath", () => {
  it("omits every empty filter", () => {
    const path = vulnerabilityObservationsPath({
      ...emptyFilters,
      scanners: ["", "  "],
      assetTypes: [],
      checkID: " ",
      cloudProvider: "",
      cloudAccountID: "",
      cloudRegion: "",
      host: "",
      repository: "",
      exploitAvailable: "",
      fixAvailable: "",
    });
    expect(path).toBe("/vulnerabilities?limit=50");
  });

  it("serializes repeatable and scalar filters with the API parameter names", () => {
    const path = vulnerabilityObservationsPath({
      ...emptyFilters,
      tenantID: "tenant-a",
      status: "open",
      scanners: ["prowler", "strix", "prowler"],
      assetTypes: ["aws_s3_bucket"],
      checkID: " s3_bucket_public_read ",
      cloudProvider: "aws",
      cloudAccountID: "123456789012",
      cloudRegion: "us-east-1",
      host: "app.example.com",
      repository: "example/repo",
      exploitAvailable: "true",
      fixAvailable: "false",
    });
    const params = new URL(path, "http://cerebro.local").searchParams;
    expect(params.getAll("scanner")).toEqual(["prowler", "strix"]);
    expect(params.getAll("asset_type")).toEqual(["aws_s3_bucket"]);
    expect(params.get("check_id")).toBe("s3_bucket_public_read");
    expect(params.get("cloud_provider")).toBe("aws");
    expect(params.get("cloud_account_id")).toBe("123456789012");
    expect(params.get("cloud_region")).toBe("us-east-1");
    expect(params.get("host")).toBe("app.example.com");
    expect(params.get("repository")).toBe("example/repo");
    expect(params.get("exploit_available")).toBe("true");
    expect(params.get("fix_available")).toBe("false");
    expect(params.get("tenant_id")).toBe("tenant-a");
  });

  it("drops tri-state values other than true and false", () => {
    const path = vulnerabilityObservationsPath({ ...emptyFilters, exploitAvailable: "yes" as never, fixAvailable: "1" as never });
    expect(path).not.toContain("exploit_available");
    expect(path).not.toContain("fix_available");
    expect(parseTriState("TRUE")).toBe("");
    expect(parseTriState("false")).toBe("false");
  });

  it("encodes the observation ID in the detail path", () => {
    expect(vulnerabilityObservationPath("a/b c", "tenant-a")).toBe("/vulnerabilities/observations/a%2Fb%20c?tenant_id=tenant-a");
    expect(vulnerabilityObservationPath("o-1", "")).toBe("/vulnerabilities/observations/o-1");
  });
});

describe("list params", () => {
  it("round-trips scanner selections through one URL value", () => {
    expect(parseListParam(" prowler, ,strix,prowler ")).toEqual(["prowler", "strix"]);
    expect(parseListParam("")).toEqual([]);
    expect(serializeListParam(["strix", "", "strix", "prowler"])).toBe("strix,prowler");
  });

  it("lists summary scanners plus any selected scanner the summary no longer reports", () => {
    expect(scannerOptions({ strix: 2, prowler: 1 }, ["legacy"])).toEqual(["legacy", "prowler", "strix"]);
    expect(scannerOptions(undefined, [])).toEqual([]);
  });
});

describe("observationContextLine", () => {
  it("describes cloud context with account name and ID", () => {
    expect(observationContextLine({ ...base, cloud: { provider: "aws", account_id: "123456789012", account_name: "example-prod", region: "us-east-1" } }))
      .toBe("aws · example-prod (123456789012) · us-east-1");
    expect(observationContextLine({ ...base, cloud: { provider: "aws", account_id: "123456789012" } })).toBe("aws · 123456789012");
  });

  it("describes network endpoints as host:port/protocol", () => {
    expect(observationContextLine({ ...base, network: { host: "app.example.com", port: 443, protocol: "tcp" } })).toBe("app.example.com:443/tcp");
    expect(observationContextLine({ ...base, network: { ip: "192.0.2.10" } })).toBe("192.0.2.10");
  });

  it("describes code locations as repository and file:line", () => {
    expect(observationContextLine({ ...base, code: { repository: "example/repo", file: "src/app.ts", start_line: 42 } })).toBe("example/repo · src/app.ts:42");
  });

  it("falls back to the scanner location, then nothing", () => {
    expect(observationContextLine({ ...base, location: "/usr/lib/libexample.so" })).toBe("/usr/lib/libexample.so");
    expect(observationContextLine(base)).toBe("");
  });
});

describe("safeExternalURL", () => {
  it("only accepts http and https URLs", () => {
    expect(safeExternalURL("https://example.com/advisory")).toBe("https://example.com/advisory");
    expect(safeExternalURL("http://example.com")).toBe("http://example.com/");
    expect(safeExternalURL("javascript:alert(1)")).toBeNull();
    expect(safeExternalURL("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(safeExternalURL("//example.com/path")).toBeNull();
    expect(safeExternalURL("CVE-2024-3094")).toBeNull();
    expect(safeExternalURL(undefined)).toBeNull();
  });
});
