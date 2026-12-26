"""Pod 안에서 1초마다 통신을 시험해 바뀐 순간을 UTC로 적는다. 인자: <초> <호스트:포트>..."""

import datetime
import socket
import sys
import time

end = time.time() + int(sys.argv[1])
while time.time() < end:
    started = time.time()
    line = []
    for target in sys.argv[2:]:
        host, port = target.split(":")
        try:
            socket.create_connection((host, int(port)), 1).close()
            line.append(f"{target}=open")
        except OSError as error:
            line.append(f"{target}={type(error).__name__}")
    print(datetime.datetime.fromtimestamp(started, datetime.UTC).strftime("%H:%M:%S.%f")[:-3], *line, flush=True)
    time.sleep(max(0, 1 - (time.time() - started)))
