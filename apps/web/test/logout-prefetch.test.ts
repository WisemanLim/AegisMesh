// GET 만으로 상태를 바꾸는 라우트(/logout)는 미리 가져오기로 실행되면 안 된다 — 운영 빌드의 <Link> 는 화면에 보이기만 해도 GET 을 보낸다.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

vi.mock("@/lib/dpop", () => ({ DPOP_COOKIE: "aegis_dpop", MFA_COOKIE: "aegis_mfa" }));          // server-only 모듈
vi.mock("@/lib/api", () => ({ SESSION_COOKIE: "aegis_session", TENANT_COOKIE: "aegis_tenant" }));
import { GET } from "@/app/logout/route";

const ROOT = join(__dirname, "..");
const files = ["app", "components"].flatMap((d) => (readdirSync(join(ROOT, d), { recursive: true }) as string[]).map((f) => join(ROOT, d, f)));

describe("logout is never prefetched", () => {
  it("no <Link> points at a route handler", () => {
    const routes = files.filter((f) => f.endsWith("/route.ts")).map((f) => `/${relative(join(ROOT, "app"), f).replace(/\/route\.ts$/, "")}`);
    expect(routes).toContain("/logout");
    const bad: string[] = [];
    for (const f of files.filter((x) => x.endsWith(".tsx"))) {
      for (const m of readFileSync(f, "utf8").matchAll(/<Link\s[^>]*?href=\{?["`]([^"`?#$]*)/g)) if (routes.includes(m[1])) bad.push(`${relative(ROOT, f)} → ${m[1]}`);
    }
    expect(bad).toEqual([]);
  });
  it("a prefetch leaves the cookies alone, a normal GET clears them", async () => {
    const get = (headers: Record<string, string>) => GET(new NextRequest("http://console.test/logout", { headers: { cookie: "aegis_mfa=x", ...headers } }));
    for (const h of [{ "next-router-prefetch": "1" }, { "sec-purpose": "prefetch;prerender" }] as Record<string, string>[]) {
      const r = await get(h);
      expect([r.status, r.headers.getSetCookie()]).toEqual([204, []]);
    }
    const r = await get({});
    expect(r.status).toBe(303);
    expect(r.headers.getSetCookie().some((c) => c.startsWith("aegis_mfa=;"))).toBe(true);
  });
});
