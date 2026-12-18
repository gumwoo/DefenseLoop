import type { NextConfig } from "next";

// 서버 런타임을 두지 않는다. 권한 판단은 모두 control-plane이 한다.
const nextConfig: NextConfig = {
  output: "export",
};

export default nextConfig;
