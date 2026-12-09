#!/bin/sh
# Arranque + vigilante do video e da rede (instalado 2026-12-08)
export LD_LIBRARY_PATH=/usr/custom/lib
/usr/custom/web_interface/start_web_interface.sh &
sleep 30
ntpd -p pt.pool.ntp.org -p pool.ntp.org
/usr/custom/rtsp &
sleep 60
f=0
n=0
while true; do
  # rede: se o router (192.168.1.1) nao responder 4 vezes seguidas (~2 min), reinicia
  if ping -c 1 -W 3 192.168.1.1 >/dev/null 2>&1; then n=0; else n=$((n+1)); logger -t camwd "sem rede $n"; fi
  r=$(printf 'DESCRIBE rtsp://127.0.0.1:554/vs1 RTSP/1.0\r\nCSeq: 1\r\n\r\n' | timeout -t 8 nc -w 5 127.0.0.1 554 2>/dev/null | head -1)
  case "$r" in
    *200*) f=0 ;;
    *) f=$((f+1)); logger -t camwd "falha $f: '$r'" ;;
  esac
  if [ $f -eq 2 ]; then
    logger -t camwd "reinicia rtsp"; killall -9 rtsp; sleep 2; /usr/custom/rtsp &
  fi
  [ $f -ge 4 ] && { logger -t camwd "reboot"; sync; reboot; }
  up=$(cut -d. -f1 /proc/uptime)
  [ $n -ge 4 ] && [ "$up" -gt 300 ] && { logger -t camwd "reboot: sem rede"; sync; reboot; }
  [ "$up" -gt 86400 ] && { logger -t camwd "reboot diario"; sync; reboot; }
  sleep 30
done
