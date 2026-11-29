# Sven server 模块卸载调用点（#422）

两个 consumer 名称为 `CASModule_Invalidate`、`asCModule_Discard`，均请求 `server / virtualFunction`。两者返回 `void`，唯一参数为 `this`。下表及后文地址均为十六进制 RVA。Windows PE32 的 image base 为 `10000000`，`this` 在 ECX；Linux ELF32 i386 由调用方在栈上传入 `this`。

| Build / 平台 | server SHA-256 | Invalidate 入口 / 大小 / 槽 | Discard 入口 / 大小 / 槽 |
| --- | --- | --- | --- |
| 8948 Windows | `61c5955cc3bcb1d4a23f8d65b5c19dd042c026e776ded937439bcdcd21973849` | AA620 / E1 / 1 | 65C40 / BB / 3 |
| 8948 Linux | `18ba7ee4e7ccd109dd43172446f463d9a12d9154dfa1f1230cb8345aadd43643` | 1D5388 / 120 / 2 | 638750 / 111 / 3 |
| 10257 Windows | `f8be8b7ba8af2a5006127c3c36ced3717d94aec1120ef8b5678e28b23f0b07c0` | AE120 / E1 / 1 | 60480 / BB / 3 |
| 10257 Linux | `7a980bbd4b03f7380092e45d0a7515085ffb5142e62589d87e2596e90d89d2ca` | 11D3B2 / 100 / 2 | 60408C / 135 / 3 |

## 进入 Invalidate 的指令

| 调用路径 | 8948 Windows | 10257 Windows | 8948 Linux | 10257 Linux |
| --- | --- | --- | --- | --- |
| CASModule::Release | AA5F9 | AE0F9 | 1D43FA | 11BA53 |
| CASModuleHandle 析构 | AA18F | ADD5F | 1D6C4F | 11EEC0 |
| Handle 析构中展开的 Release | AA1AB | ADD7B | 调用 Release | 调用 Release |
| CASModuleBuilder::Build 中展开的 Release | A9FCE | ADB99 | 调用 Release | 调用 Release |
| 插件清理（RemoveModule 之后） | 2A7870、2A87E7、2A8929、2A936B、2A9416 | 2B6310、2B7229、2B7334、2B7E05、2B7E96、2B8086 | 2503CC | 1995C4 |

上表中的 Windows 调用都经模块虚表 `+4`。Linux 的 Release 和 Handle 析构经虚表 `+8` 调用；RemovePluginData 分别在 `2503C2`、`1995BA` 从虚表 `+8` 取目标，然后尾跳。Release 在最后一个引用释放且 valid 标志仍置位时进入该槽。Windows 多处展开了 Release 或插件清理，表中各处仍执行虚调用。

## 进入 Discard 的指令

| 调用路径 | 8948 Windows | 10257 Windows | 8948 Linux | 10257 Linux |
| --- | --- | --- | --- | --- |
| CASModule::Invalidate | AA6EA | AE1EA | 1D540B | 11D41A |
| asCScriptEngine::GetModule，替换已有模块 | 880D2 | 857C2 | 6662C8 | 638003 |
| asCScriptEngine::DiscardModule | 8811C | 8580C | 66631B | 638030 |
| asCScriptEngine::ShutDownAndRelease | 87881 | 84F62 | 66A7A6、66A7D5、66A7F2、66A811、66A82E、66A848、66A862 | 63CA9A、63CAE0、63CAFC、63CB18、63CB33、63CB4E、63CB6A、63CB8B、63CBA7、63CBBD、63CBD3、63CBE9、63CBFF、63CC15、63CC2B |

这些指令经脚本模块虚表 `+C` 调用。Linux shutdown 的多条指令来自展开的模块遍历。10257 Linux 的 shutdown 存在比较虚函数地址的优化分支（`63CA35–63CA43`），比较的槽偏移为 `118`。逐个追踪模块数组元素后，表中每个 Discard 调用仍取自槽 `+C`。

核查覆盖 SDK 的模块、句柄、插件管理以及 AngelScript engine 的模块替换、按名丢弃和关闭路径。另在四份 server 的反汇编中检索了目标入口的直接调用及尾跳和 Invalidate 的连续清理调用。每份 binary 只找到一处两项清理相邻的调用序列，已识别的调用点均保留目标入口分派，未发现比较目标虚函数后执行内联函数体的旁路。间接调用按接收对象和数据流归属；仅凭相同槽偏移无法判定其他类的虚调用。

分析脚本优先按类名解析当前 binary 的虚表，按 ABI 槽位读取函数入口。缺少 asCModule RTTI 的 Windows 构建可通过 Build 的重建失败诊断字符串定位 Build，从该函数的虚表引用回推表首，再以构造函数写入的虚表指针核实表首并读取 Discard。确定入口后才生成记录的 `vfunc_sig`。

## 通知窗口和用户数据

四份二进制的 Invalidate 都先检查并清除 valid 字节（Windows `this+24`，Linux `this+34`），再清定时器、有 hook manager 时移除 hooks、清函数缓存。Windows 将缓存遍历与清空展开在函数体内。脚本模块非空时，包装层保存 `CASServerManager+18`，写入当前 CASModule，虚调用 Discard，恢复旧值并清空 `this+8`。

| 操作 | 8948 Windows | 10257 Windows | 8948 Linux | 10257 Linux |
| --- | --- | --- | --- | --- |
| 清定时器 / 清 hooks | AA634 / AA640 | AE134 / AE140 | 1D53BB / 1D53CE | 11D3E2 / 11D3F1 |
| 清函数缓存 | AA645–AA6CE | AE145–AE1CE | 1D53DC | 11D3F9 |
| 写活动模块 / 恢复旧值 | AA6E2 / AA6F2 | AE1E2 / AE1F2 | 1D5402 / 1D541D | 11D412 / 11D427 |
| 构造时传入 2710 / 调用 SetUserData | AA4AD / AA4B9 | ADF9E / ADFAA | 1D51B8 / 1D51BF | 11CF77 / 11CF86 |

构造函数的接收对象是 `m_pModule`，用户数据是包装对象自身，键 `0x2710` 等于十进制 10000。四份 binary 的 SetUserData 槽偏移均为 `AC`。这项构造证据可供下游评估反查方案。

按 Invalidate 的动态调用范围筛选时，由 engine 单独执行的 Discard 不触发通知。若构建失败后的清理经已创建包装对象的最后一次 Release 进入 Invalidate，仍符合通知条件；能否收到通知取决于实际清理路径。
