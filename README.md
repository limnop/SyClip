# SyClip (sy)

低占用、原生 Wayland、端到端加密的剪贴板同步。

| 路径 | 说明 |
|---|---|
| `sy-proto/` | 共享协议与加密 crate（本仓库内） |
| `sy-linux/` | 子模块：Linux 客户端 |
| `sy-windows/` | 子模块：Windows 客户端（文本同步原型） |
| `sy-server/` | 子模块：中继服务端 |
| `sy-android/` | 子模块：Android 客户端 |

克隆：`git clone --recurse-submodules ...`

## 建圈与注销

先更新 sy-server，再更新客户端。管理操作复用协议 v3 的 TLS 连接与挑战，新增帧 15、16。旧服务端不支持注销。

- Linux 在交互终端执行 `sy register HOST:PORT USER`。Windows 在 Windows Terminal 中执行 `.\sy.exe register HOST:PORT USER SHA256`，SHA256 是服务端证书指纹。扫码保存后回车关闭。终端过小时按提示放大。
- Android 在同步页创建圈子，用另一台设备扫码或选择本机 Aegis 导入，保存后点「已保存，关闭」。二维码只在本次建圈过程中提供，关闭或结束进程后无法重新打开。请先备份 Aegis。
- Android 已配对设备在同步页管理圈子。未配对设备在「加入已有圈子」页填写用户名和六位码，直接使用下方注销管理按钮，无需加入。发起时先确认影响，再重新输入圈名。
- Linux 和 Windows 在终端使用以下命令。Windows 把 sy 换为 .\sy.exe。发起注销时按提示重新输入圈名，再输入 DELETE。验证码在交互提示中输入。

```sh
# 本机已配对
sy circle status
sy circle delete
sy circle cancel

# 本机未加入目标圈子
sy circle status HOST:PORT USER SHA256
sy circle delete HOST:PORT USER SHA256
sy circle cancel HOST:PORT USER SHA256
```

注销由服务端计时。任何已授权设备或持有有效 Aegis 码的用户都可以在 15 分钟内撤销。重复发起不延长截止时间。到期后服务端移除圈子、设备授权、加密密钥和 TOTP 密钥并断开连接。离线时到期的圈子在服务端重启时清理。此操作不远程擦除设备历史、本地凭据、Aegis 条目或已有备份。
