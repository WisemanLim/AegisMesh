/** @type {import('next').NextConfig} */
// 폐쇄망 번들 반입(서버 액션 파일 업로드) — API 한도(50MB)와 맞춘다.
// Next 16 dev 서버는 localhost 밖 출처의 개발 자원 요청을 막아 127.0.0.1 접속 시 화면이 하이드레이션되지 않는다 → 허용(dev 전용, 운영 빌드 무관).
// dev 서버가 소스 폴더에 AGENTS.md 를 만들지 않게 한다(agentRules·agentUpgrade).
export default { allowedDevOrigins: ["127.0.0.1"], agentRules: false, output: "standalone", poweredByHeader: false, experimental: { agentUpgrade: false, serverActions: { bodySizeLimit: "50mb" } } };
