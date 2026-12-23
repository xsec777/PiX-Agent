# Third-Party Notices

PiX（`extension/toolbox-data.ts`）工具卡编排或随离线包分发时涉及的第三方工具及上游许可证汇总如下。各工具版权归其原作者所有；完整许可原文请查阅对应工具目录内的 `LICENSE` 文件或其上游仓库。

> 注：本 git 代码仓库不包含任何第三方可执行文件；如需使用以下工具，请自行获取或通过 `PIX_TOOLS_ROOT` 指定本地工具目录。

| 工具 | 分类 | 上游 | 许可证 |
| --- | --- | --- | --- |
| subfinder | recon | https://github.com/projectdiscovery/subfinder | MIT |
| httpx | recon | https://github.com/projectdiscovery/httpx | MIT |
| katana | recon | https://github.com/projectdiscovery/katana | MIT |
| nuclei / nuclei-templates | exploit | https://github.com/projectdiscovery/nuclei | MIT |
| crt.sh | recon | https://github.com/az7rb/crt.sh | MIT |
| ffuf | recon | https://github.com/ffuf/ffuf | MIT |
| dirsearch | recon | https://github.com/maurosoria/dirsearch | MIT |
| URLFinder | recon | https://github.com/pingc0y/URLFinder | MIT |
| waybackurls | recon | https://github.com/tomnomnom/waybackurls | MIT |
| OneForAll | recon | https://github.com/shmilylty/OneForAll | MIT |
| LinkFinder | recon | https://github.com/GerbenJavado/LinkFinder | MIT |
| EHole | recon | https://github.com/EdgeSecurityTeam/EHole | GPL-3.0 |
| nmap | recon | https://nmap.org/ | NPSL（Npcap 许可见其安装目录） |
| masscan | recon | https://github.com/robertdavidgraham/masscan | MIT |
| rotor-goddess (`rg_cli.py`) | recon | 独立扩展（不随代码库分发） | 见工具目录内说明 |
| sqlmap | exploit | https://github.com/sqlmapproject/sqlmap | GPL-2.0 |
| jwt-tool | crypto | https://github.com/ticarpi/jwt_tool | GPL-3.0 |
| jwtcrack | crypto | 独立扩展脚本（不随代码库分发） | 见工具目录内说明 |
| fscan | intranet | https://github.com/shadow1ng/fscan | MIT |
| netexec (`nxc`) | intranet | https://github.com/Pennyw0rth/NetExec | BSD-3-Clause |
| impacket | intranet | https://github.com/fortra/impacket | Apache-2.0（含 SSF 修改条款） |
| certipy | intranet | https://github.com/ly4k/Certipy | MIT |
| bloodhound | intranet | https://github.com/SpecterOps/BloodHound | Check upstream license |
| pypykatz | intranet | https://github.com/skelsec/pypykatz | MIT |
| ligolo-ng | intranet | https://github.com/nicocha30/ligolo-ng | GPL-3.0 |
| chisel | intranet | https://github.com/jpillora/chisel | MIT |
| frp | intranet | https://github.com/fatedier/frp | Apache-2.0 |
| proxychains | intranet | https://github.com/rofl0r/proxychains-ng | GPL-2.0（Windows 适配版见对应上游） |
| ssh-tunnel | intranet | OpenSSH（系统/外部自备，工具卡 `tested: false`） | BSD-style |
| socat | intranet | http://www.dest-unreach.org/socat/ | GPL-2.0 |
| nc (netcat) | intranet | 系统/外部自备 | Check upstream license |
| linpeas / winpeas | intranet | https://github.com/peass-ng/PEASS-ng | Check upstream license |
| capa | reverse | https://github.com/mandiant/capa | Apache-2.0 |
| radare2 | reverse | https://github.com/radareorg/radare2 | LGPL-3.0 |
| yara-x | reverse | https://github.com/VirusTotal/yara-x | BSD-3-Clause |
| strings-bin (GNU binutils) | reverse | https://www.gnu.org/software/binutils/ | GPL-3.0（运行库 LGPL） |
| kubectl-ro | cloud | https://kubernetes.io/docs/reference/kubectl/ | Apache-2.0 |

> **可选词表说明**：字典合集（如 dirsearch 字典 / SecLists）遵循各自上游混合许可，不随 git 代码仓库分发，仅限授权安全测试使用。  
> **调用入口说明**：`rotor-goddess` 扩展在工具卡中的标准 CLI 包装入口为 `rg_cli.py`（通过 `PIX_TOOLS_ROOT` 或本地 `tools/` 目录定位）。
