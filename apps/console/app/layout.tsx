import type { Metadata } from "next";
import localFont from "next/font/local";
import type { ReactNode } from "react";
import "./globals.css";

// 글꼴은 콘솔이 직접 내준다. 보안 콘솔이 외부 CDN에 기대지 않게 한다. 라이선스는 src/fonts/LICENSE.txt(SIL OFL 1.1).
const pretendard = localFont({
  src: "../src/fonts/PretendardVariable.woff2",
  weight: "45 920",
  display: "swap",
  variable: "--font-pretendard",
});

export const metadata: Metadata = {
  title: "DefenseLoop 콘솔",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="ko" className={pretendard.variable}>
      <body>{children}</body>
    </html>
  );
}
