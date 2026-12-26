# Aria2 BT Tracker 清单（aria2-trackers.md）

> 用途：供 VPS Hub 的 Aria2 离线下载模块一键更新 BT Tracker 使用。
> 自动更新：由 GitHub Actions（`.github/workflows/update-lists.yml`）每日拉取公开列表并校验去重后更新。
> 格式约定：每行一条合法 Tracker 地址（仅允许 `http://`、`https://`、`udp://`、`ws://`、`wss://`），去重后至少 10 条。

<!-- TRACKERS:START -->
```text
udp://tracker.opentrackr.org:1337/announce
udp://open.stealth.si:80/announce
udp://open.demonii.com:1337/announce
udp://open.tracker.cl:1337/announce
udp://exodus.desync.com:6969/announce
udp://tracker.qu.ax:6969/announce
udp://tracker.torrent.eu.org:451/announce
udp://tracker.theoks.net:6969/announce
udp://tracker-udp.gbitt.info:80/announce
udp://tracker.corpscorp.online:80/announce
udp://tracker.startwork.cv:1337/announce
udp://tracker.bittor.pw:1337/announce
udp://tracker2.dler.org:80/announce
udp://tracker.dler.org:6969/announce
udp://explodie.org:6969/announce
http://tracker.dler.com:6969/announce
udp://retracker01-msk-virt.corbina.net:80/announce
udp://tracker.t-rb.org:6969/announce
udp://tracker.ixuexi.click:6969/announce
udp://tracker.edkj.club:6969/announce
```
<!-- TRACKERS:END -->
