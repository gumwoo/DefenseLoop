import { Suspense } from "react";
import { Console } from "./_components/Console";

// 화면은 이 한 페이지다. 사건 상세는 ?incident=<ID>로 연다. 정적 파일만으로 어느 주소든 열리게 하려고 경로를 나누지 않았다.
export default function HomePage() {
  return (
    <Suspense>
      <Console />
    </Suspense>
  );
}
