const dateTime = new Intl.DateTimeFormat("ko-KR", {
  month: "long",
  day: "numeric",
  weekday: "short",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

const time = new Intl.DateTimeFormat("ko-KR", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

/** 예: 12월 22일 (월) 10:24 */
export function formatDateTime(iso: string): string {
  return dateTime.format(new Date(iso));
}

/** 예: 10:24:05. 같은 사건의 기록은 초까지 본다. */
export function formatTime(iso: string): string {
  return time.format(new Date(iso));
}

/** 예: 30분, 24시간 */
export function formatDuration(seconds: number): string {
  if (seconds % 60 !== 0) {
    return `${seconds}초`;
  }
  return seconds % 3600 === 0 ? `${seconds / 3600}시간` : `${seconds / 60}분`;
}

/** 목록용. 1시간 안이면 "n분 전", 아니면 날짜와 시각. */
export function formatAgo(iso: string, now: number): string {
  const minutes = Math.floor((now - new Date(iso).getTime()) / 60_000);
  if (minutes < 1) {
    return "방금";
  }
  if (minutes < 60) {
    return `${minutes}분 전`;
  }
  return formatDateTime(iso);
}
