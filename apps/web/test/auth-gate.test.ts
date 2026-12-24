import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { GET } from "@/app/auth/gate/route";

const gate = async (to: string) => (await GET(new NextRequest(`http://console.test/auth/gate?to=${encodeURIComponent(to)}`))).text();

describe("auth gate", () => {
  it("query cannot add markup to the page", async () => {
    const html = await gate(`/enroll?x=</script><b id="x">&lt;`);
    expect(html.match(/<\/?[a-z!][^>]*/gi)).toHaveLength(5);            // doctype · meta · meta · script · /script
    expect(html).toContain("&lt;/script>&lt;b id=&quot;x&quot;>&amp;lt;");
  });
  it("destination survives escaping", async () => {
    const to = "/enroll?next=%2Foverview&x=<1>";
    const js = (await gate(to)).match(/location\.replace\((.*)\)<\/script>/)![1];
    expect(JSON.parse(js)).toBe(to);
  });
  it("other destinations fall back to overview", async () => {
    for (const to of ["//evil.test", "https://evil.test", "/enrollx", "/admin"]) expect(await gate(to)).toContain('location.replace("/overview")');
  });
});
