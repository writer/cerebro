import { describe, expect, it } from "vitest";

import {
  manualShare,
  provenanceClassLabel,
  provenanceExplainPath,
  provenanceIncomplete,
  provenanceSummaryPath,
  provenanceToolLabel,
} from "@/lib/provenance";

describe("provenance helpers", () => {
  it("drops unknown filter values instead of sending them to the API", () => {
    expect(provenanceSummaryPath({ tenant_id: "tenant-a", class: "manual", tool: "terraform" }))
      .toBe("/grc/inventory/provenance/summary?tenant_id=tenant-a&class=manual&tool=terraform");
    expect(provenanceSummaryPath({ tenant_id: "tenant-a", class: "clickops", tool: "ansible" }))
      .toBe("/grc/inventory/provenance/summary?tenant_id=tenant-a");
  });

  it("only builds an explain path for a non-empty URN", () => {
    expect(provenanceExplainPath("  ", { tenant_id: "tenant-a" })).toBeNull();
    expect(provenanceExplainPath("urn:cerebro:tenant-a:aws_s3_bucket:arn:aws:s3:::example-data", {}))
      .toBe("/grc/inventory/provenance/explain?urn=urn%3Acerebro%3Atenant-a%3Aaws_s3_bucket%3Aarn%3Aaws%3As3%3A%3A%3Aexample-data");
  });

  it("computes manual share from the same population", () => {
    expect(manualShare({ resources: 4, by_class: { manual: 1, gitops: 3 }, by_tool: {} })).toBe(0.25);
    expect(manualShare({ resources: 0, by_class: {}, by_tool: {} })).toBe(0);
    expect(manualShare(undefined)).toBe(0);
  });

  it("labels classes and tools and flags incomplete reads", () => {
    expect(provenanceClassLabel("manual")).toBe("Changed outside GitOps");
    expect(provenanceClassLabel("future_class")).toBe("future_class");
    expect(provenanceToolLabel("cdk")).toBe("AWS CDK");
    expect(provenanceIncomplete({ resources_truncated: false, changes_truncated: true, trusts_truncated: false, stacks_truncated: false })).toBe(true);
    expect(provenanceIncomplete({ resources_truncated: false, changes_truncated: false, trusts_truncated: false, stacks_truncated: false })).toBe(false);
  });
});
