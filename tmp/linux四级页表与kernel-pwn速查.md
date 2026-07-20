# Linux 四级页表 + Kernel PWN（CTF向速查）

## 1. 四级页表到底在做什么

在 x86_64（不开 5-level paging）里，虚拟地址通过 4 级页表翻译到物理地址：

- PGD（又常叫 PML4）
- PUD（又常叫 PDPT）
- PMD（又常叫 PD）
- PTE（又常叫 PT）

每级索引都是 9 bit，页内偏移 12 bit（4KB 页）。

虚拟地址位划分（48-bit canonical VA）：

- bit 47..39: PGD index
- bit 38..30: PUD index
- bit 29..21: PMD index
- bit 20..12: PTE index
- bit 11..0 : page offset

核心理解：

- 一次访存本质是“按索引走 4 层指针树”，最后拿到物理页框号 + offset。
- 如果中间层开启大页：
  - PMD huge page = 2MB
  - PUD huge page = 1GB
  就会提前结束，少走几层。

---

## 2. CTF 里你最该盯的页表标志位（PTE flags）

常见与利用强相关的位：

- Present（P）：页是否存在
- RW：是否可写
- US：用户态是否可访问（内核页通常 US=0）
- NX（XD）：是否不可执行
- Global：TLB 全局页
- Accessed / Dirty：访问与脏位

对 pwn 思路的意义：

- 想从内核态执行用户页代码，会被 SMEP/SMAP、US 位、NX 等机制卡住。
- 想把某页变成可执行/可写，本质是改对应页表项或走 ROP 调内核接口间接达成。
- 任意写原语如果能写到页表页，价值极高（可直接改权限/映射）。

---

## 3. 四级页表和 kernel pwn 的连接点

### 3.1 为什么很多题先泄漏地址

因为你需要把“符号”变成“绝对地址”：

- 内核代码基址（text base）
- 某结构体所在地址（task_struct/cred 等）
- 物理直映区（physmap）地址

没有地址，ROP 链、对象伪造、函数指针覆盖都不稳。

### 3.2 常见利用模型（抽象）

1. 先拿内核信息泄漏（至少一个内核指针）
2. 再拿任意读/任意写/UAF/OOB 等原语
3. 定位关键对象或函数指针
4. 覆写控制流或数据流（例如 cred 相关路径）
5. 提权后稳定返回用户态

### 3.3 页表视角下的高频招法

- UAF + slab 喷射：抢占目标对象，覆盖函数指针或 ops。
- 直接利用 physmap：把“已知物理页”映射到可控虚拟地址附近做读写联动。
- ret2dir 思路（老题常见）：通过直映区别名绕过某些限制。
- 页表项篡改题：直接把目标页改成 RWX 或把 US/RW/NX 调成有利状态。

---

## 4. 不开 KASLR 时的常见地址（x86_64, 4-level）

前提：

- CONFIG_RANDOMIZE_BASE=n（关闭内核 KASLR）
- 5-level paging 未开启
- 以下为 CTF/常见发行版内核布局速查，具体以内核配置和版本为准

### 4.1 你最常用的几个固定锚点

- 内核映像基址（__START_KERNEL_map）：
  - 0xffffffff80000000
- 常见 _text 起点（很多题里看到的内核代码段基址）：
  - 0xffffffff81000000（常见值）
- 模块区（常见老布局，供题目快速判断）：
  - 起始常见 0xffffffffa0000000

### 4.2 直映区 / vmalloc / vmemmap（常见）

现代常见（很多新内核/CTF 环境）：

- direct map（physmap）base 常见：0xffff888000000000
- vmalloc 区常见起点：0xffffc90000000000
- vmemmap 区常见起点：0xffffea0000000000

一些老资料里会见到：

- physmap base = 0xffff880000000000

这两种都要会认，题目通常会通过泄漏值让你快速判断是哪一套。

### 4.3 实战换算公式（不开 KASLR 时）

若题目环境是 physmap_base = 0xffff888000000000：

- phys_to_virt(phys) = phys + 0xffff888000000000
- virt_to_phys(virt) = virt - 0xffff888000000000（仅 direct map 地址可这样算）

用途：

- 当你能控制/获知某页物理地址时，可快速推到内核虚拟直映地址做利用。

---

## 5. CTF 读题时的“页表脑内流程”

拿到题先按这 6 问走，思路会很清晰：

1. 现在拿到的是哪种原语？（读/写/UAF/OOB/泄漏）
2. 泄漏值属于哪个区？（text / module / physmap / heap）
3. KASLR 开没开？没开就直接用固定基址；开了先算 slide
4. 利用目标是控制流还是数据流？
5. 会不会被 SMEP/SMAP/KPTI/NX 卡住？
6. 最短提权路径是什么？（cred 链、modprobe_path、函数指针、ROP）

---

## 6. 常见误区

- 把所有高地址都当成 text：错误。先判断属于哪个虚拟区间。
- 见到 0xffff88... 就盲算 physmap：有些环境是 0xffff880...，先确认。
- 直接套旧 exp：内核版本差异会影响结构体偏移、缓解机制、符号可见性。

---

## 7. 一句话总结

四级页表是“虚拟地址到物理地址的索引树”；kernel pwn 的核心是“拿到原语后，借助地址布局把读写/控制流精确打到关键对象”。不开 KASLR 时，固定基址就是你最快的定位工具。