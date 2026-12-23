#!/bin/bash
# list the SSIDs of all wifi connection profiles (one per line)
nmcli -t -f NAME,TYPE connection show 2>/dev/null | grep '802-11-wireless' |  cut -d: -f1 | while read -r c; do
  nmcli -g 802-11-wireless.ssid connection show "$c" 2>/dev/null
done | sort -u
