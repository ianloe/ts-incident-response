import { describe, expect, it } from "vitest";
import { buildIocCsv, buildStix21Bundle, defangIoc } from "../ioc";
import { STARTER_PLAYBOOKS } from "../starter-playbooks";

describe("Phase 3 Playbooks, Defanging & STIX 2.1", () => {
  it("provides all 12 required starter playbooks", () => {
    expect(STARTER_PLAYBOOKS).toHaveLength(12);
    const slugs = new Set(STARTER_PLAYBOOKS.map((p) => p.slug));
    expect(slugs.has("ransomware")).toBe(true);
    expect(slugs.has("bec")).toBe(true);
    expect(slugs.has("ai-system-incident")).toBe(true);
  });

  it("defangs URLs, IPv4 addresses, domains, and emails safely", () => {
    expect(defangIoc("url", "https://evil.example.com/payload.exe")).toBe(
      "hxxps://evil[.]example[.]com/payload[.]exe"
    );
    expect(defangIoc("ipv4", "198.51.100.42")).toBe("198[.]51[.]100[.]42");
    expect(defangIoc("email", "attacker@evil.example")).toBe(
      "attacker[@]evil[.]example"
    );
  });

  it("exports valid STIX 2.1 bundle and CSV", () => {
    const sample = [
      {
        id: "11111111-1111-1111-1111-111111111111",
        type: "ipv4",
        value: "198.51.100.42",
        defangedValue: "198[.]51[.]100[.]42",
        tlpLevel: "TLP:AMBER",
        confidence: 90,
        notes: "C2 server",
        createdAt: new Date("2026-12-30T12:00:00.000Z"),
      },
    ];
    const bundle = buildStix21Bundle("INC-20261230-TEST", sample);
    expect(bundle.type).toBe("bundle");
    expect(bundle.objects).toHaveLength(1);
    expect(bundle.objects[0]!.spec_version).toBe("2.1");
    expect(bundle.objects[0]!.pattern).toBe("[ipv4-addr:value = '198.51.100.42']");

    const csv = buildIocCsv(sample);
    expect(csv).toContain("defanged_value");
    expect(csv).toContain("198[.]51[.]100[.]42");
  });
});
