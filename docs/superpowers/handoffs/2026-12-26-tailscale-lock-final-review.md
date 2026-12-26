**复验结论：2 PASS，1 FAIL。仅静态只读，未运行测试。**

1. **PASS** `tailscale_subprocess_lock_test.go:29–139、210–319` 独立子进程覆盖启用、停用、移除，保留真实事务链，隔离系统副作用，验证超时回收及锁释放。
2. **PASS** `components_demand.go:66–83` 统一先取 store 锁，再检查 Pending、获取组件锁。`command.go:44–47` CLI 会预建状态目录，未证实首次使用回归。
3. **FAIL** `store.go:137–145、159–164` 保存失败后重读 journal，吞掉读取及解析错误，且跳过 `189–194` 的结构校验。若损坏 journal 缺 Original、Current 仍匹配且无 Pending，`476–491` 仍允许 `lockdown.go:123–129` 写入已提交 marker，未严格 fail closed。

其他既有风险不在本次范围。