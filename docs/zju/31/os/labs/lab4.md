# Lab4: 用户态

[TOC]

> [实验文档地址](https://os.pages.zjusct.io/fa26/doc-shoulidan/lab4/)
>
> 本次实验的目标是：**运行真正的用户态程序**.
>
> 我们需要解决下列问题：
>
> - **如何运行用户态程序？**
>
>     在 Lab1 学习链接器脚本时，我们知道普通应用程序是 ELF 格式的可执行文件。所以我们要**写一个 ELF 加载器**，解析 ELF 文件，并将其加载到用户态进程的地址空间中。
>
>     既然要加载到用户态进程的地址空间，我们还需要**设计用户态程序的内存布局**，比如代码、数据、堆栈等段的位置和权限。
>
> - **用户态程序如何调用内核服务？**
>
>     在理论课上我们学习了**系统调用**的概念。用户态程序不能直接执行和敏感资源（如硬件设备、内存管理单元等）相关的操作，而是**通过系统调用请求内核代为执行**。因此，我们需要**进一步完善 Trap 处理机制，以实现系统调用**，即处理来自用户态的 ecall 异常。

## 环境配置

```bash
git checkout -b lab4
git fetch upstream
git merge upstream/lab4
```

解决完 merge conflict 之后就可以开始了.

## 内核对用户态的支持

### 用户态内存布局

![](figures/lab4/0.png)

虚拟内存可以对不同的程序实现物理地址的不同映射，有以下优点：

* **简化：**使得不同物理地址映射到相同的逻辑地址上，让其以为“自己独占整个内存空间”. 这样能忽略映射封装以及碎片化问题.

* **隔离：**为每个用户态进程提供一个独立的地址空间，防止它们互相干扰.

> 在 Lab3 中我们已经知道 `0x0000000000000000~0x0000003fffffffff` 是用户空间的地址范围，我们可以自由设计这部分空间的布局。本实验采用非常简单的设计：
>
> - 把整个程序（代码、数据等）放到这段空间的开头（细节见 Part 2 ELF 加载）
> - 把用户态栈放到这段空间的末尾，即设置 `sp` 初始值为 `0x0000004000000000`



### 进程页表及其拷贝

似乎没什么特别的东西，只需要记住：

> 进程的创建阶段：
>
> - PID 0：最初的进程，应当将其页表设置为内核页表 `swapper_pg_dir`
> - 其他进程：都是由 `copy_process()` 创建的，应当将父进程的页表进行**深拷贝**，得到子进程的页表
>
> 页表是三级树形结构，最底层的 PTE 指向相应的物理页. 对于这样的间接引用结构，存在两种拷贝方式：
>
> - **浅拷贝（Shallow Copy）**：仅拷贝页表结构本身，PTE 仍然指向相同的物理页. 
>
>     浅拷贝一般需要配合**引用计数**使用，可以联想 C++ 语言中的共享指针（`shared_ptr`）
>
> - **深拷贝（Deep Copy）**：不仅拷贝页表结构，还为每个 PTE 指向的物理页分配新的物理页，并将原物理页的内容复制到新页中



### 物理页引用计数

每个进程都有页表的时候，共享指针的情况就容易引发问题：释放某页表的时候，页表指向的页如果释放，容易让同样指向该页表的页变成指向非法内存，从而导致exception.

<img src="figures/lab4/1.png" style="zoom: 50%;" />

> 为此 Buddy System 提供了物理页的引用计数机制. API 如下：
>
> - `alloc_page/alloc_pages()`：分配物理页时，引用计数初始化为 1
> - `get_page()`：引用计数加 1
> - `put_page()`：引用计数减 1，当引用计数变为 0 时，释放该物理页
>
> 最后分析页表中存在哪些映射，如何做引用计数管理：
>
> * **内核空间的映射：**在 Lab3 中我们将物理内存 `0x80000000~0x88000000` 直接映射到内核空间 `0xffffffd600000000~0xffffffd608000000`. 所有用户态、内核态进程的页表中都包含这部分映射，这些页也永远不需要释放、不需要引用计数管理.
>
>     进一步地，我们可以在三级页表中让这部分页表共享，即指向同一份子页表数据结构，**节省内存开销**. 如下图所示：
>
>     <img src="figures/lab4/2.png" style="zoom: 50%;" />
>
> * **用户空间的映射：**上一节描述的 `0x0000000000000000~0x0000003fffffffff` 的区域，将在 Part2 展开讲解.
>
>     简单来说，我们会先 `alloc_page()` 分配物理页，然后在用户态进程的页表中创建对应的映射. 在释放页表时，对用户空间的页面调用 `put_page()`.
>
>     **对于本实验，所有用户态进程的用户态内存都是独立的一份拷贝，并不会出现上面描述的指向同一个页面的情况. 此时引用计数看起来好像没什么用，但它为下一个实验的 Fork 和写时复制（Copy-On-Write, COW）打下了基础.**

这几段似乎都不太能跳过，也没办法凝练一下总结成笔记，总之本project的实验简化了逻辑，不同用户态的映射地址之间是独立的.



### Task 1: 实现进程页表

**任务：**

- **实现页表的工具函数，见 `kernel/arch/riscv/kernel/vm.c`：**

    - **请你补全 `copy_pgd()`。该函数接收一个三级页表，对其进行深拷贝，返回新页表。它的实现和 Lab3 中的 `create_mapping()` 类似。**

        **特例：对于内核空间的页表项，按上面的描述直接共享即可。**

        

        首先查一下 typedef 位置知道，`pgd_t` 就是 `uint64_t` (位于 `vm.h:55`). 由上面知道，深拷贝（Deep Copy）不仅拷贝页表结构，还为每个 PTE 指向的物理页分配新的物理页，并将原物理页的内容复制到新页中，注意到下面的 `free_pgd` 遍历逻辑跟这个一样，所以参照实现如下：

        ```c
        pgd_t *copy_pgd(pgd_t *old_pgd)
        {
        	/* Lab4 Task1 */
        	pgd_t *new_pgd = (pgd_t *)alloc_page();
        	memset(new_pgd, 0, PGSIZE);
        	for (uint64_t i = 0; i < PGSIZE / sizeof(*old_pgd); i++) {
        		pgd_t pte = old_pgd[i];
        		if (!(pte & PTE_V)) continue; // 说明是无效页
        
        		if (i >= VA2VPN2(VM_DIRECT_START) && i <= VA2VPN2(VM_DIRECT_END)) {
        			new_pgd[i] = pte; // kernel region, 直接 copy
        			continue;
        		}
        
        		// 为新页表分配一张 L1 页表，并让新 pte 页表的第 i 项指向它
        		const pgd_t *old_level1 = (const pgd_t *)PA2VA(PTE2PA(pte));
        		pgd_t *new_level1 = alloc_page();
        		memset(new_level1, 0, PGSIZE);
        		new_pgd[i] = (pte & ~PTE_PPN) | PTE_PA2PPN(VA2PA(new_level1));
        
        		for (uint64_t j = 0; j < PGSIZE / sizeof(*old_level1); j++) {
        			pgd_t level1_pte = old_level1[j];
        			if (!(level1_pte & PTE_V)) continue;
        
        			// 为新页表分配一张 L0 页表，并让新 L1 页表的第 j 项指向它
        			const pgd_t *old_level0 = (const pgd_t *)PA2VA(PTE2PA(level1_pte));
        			pgd_t *new_level0 = alloc_page();
        			memset(new_level0, 0, PGSIZE);
        			new_level1[j] = (level1_pte & ~PTE_PPN) | PTE_PA2PPN(VA2PA(new_level0));
        
        			for (uint64_t k = 0; k < PGSIZE / sizeof(*old_level0); k++) {
        				pgd_t leaf = old_level0[k];
        				if (!(leaf & PTE_V)) continue;
        
        				// 为新页表分配 leaf page，并让新 L0 页表的第 k 项指向它
        				const void *old_page = (const void *)PA2VA(PTE2PA(leaf));
        				void *new_page = alloc_page();
        				memcpy(new_page, old_page, PGSIZE);
        				new_level0[k] = (leaf & ~PTE_PPN) | PTE_PA2PPN(VA2PA(new_page));
        			}
        		}
        	}
        	return new_pgd;
        }
        ```

        | `free_pgd()` 遇到的表项              | `copy_pgd()` 对应的操作                                      |
        | ------------------------------------ | ------------------------------------------------------------ |
        | 无效表项，跳过                       | 跳过，新表项保持为零                                         |
        | 内核直映区的 L2 表项，跳过释放       | 原样复制表项，共享下级页表                                   |
        | 用户空间的 L2 或 L1 表项，进入下一级 | 分配新的下级页表，复制下级内容，并将新表项的 PPN 指向新页表  |
        | 用户空间的 L0 表项，释放数据页       | 分配新的 4 KiB 数据页并复制内容，将新表项的 PPN 指向新数据页 |

         <img src="figures/lab4/copy_pgd.jpg" style="zoom: 33%;" />

    - **我们提供了 `free_pgd()` 用于释放三级页表，并且用 Buddy System 的 `put_page()` 释放物理页。同样地，内核空间的页表项指向的物理页直接跳过**

        只需要看而不用实现. 感觉对上面的实现比较有启发.

- **相应地，进程的整个生命周期也需要维护页表，见 `kernel/arch/riscv/kernel/proc.c`：**

    - **请你修改 `task_init()`，设置第一个进程的页表，即将 `pgd` 指向内核页表 `swapper_pg_dir`**

        只加了一行：

        ```c
        task_1->pgd = swapper_pg_dir;

    - **请你修改 `release_task()`，添加进程页表的释放**

        ```c
        	...	
        	if (task->pgd != swapper_pg_dir)
        		free_pgd(task->pgd);
        	kmem_cache_free(task_cache, task);
        	...
        ```

        这里要在free task之前先free掉其中的pgd，一开始没注意.

    - **请你修改 `copy_process()`，添加进程页表的拷贝**

        反正只加了一行：

        ```c
        new_proc->pgd = copy_pgd(old->pgd);
        ```

- **我们修改了 `kernel/arch/riscv/kernel/entry.S` 的 `__switch_to`，在切换进程时切换页表**



### 用户栈和内核栈

> 用户态 Trap 进入内核态时，`sp` 指向用户空间，内核的代码不能直接使用这个栈，以下原因：
>
> - **隔离：**PTE 中的 `U` 位起到了隔离用户态和内核态数据的作用：
>
>     > The U bit indicates whether the page is accessible to user mode. U-mode software may only access the page when U=1. If the SUM bit in the sstatus register is set, supervisor mode software may also access pages with U=1. However, supervisor code normally operates with the SUM bit clear, in which case, supervisor code will fault on accesses to user-mode pages. Irrespective of SUM, the supervisor may not execute code on pages with U=1.
>
>     `sstatus.SUM` 默认为 0，因此内核态代码无法访问用户态数据，包括用户栈.
>
> - **安全：**把 `sstatus.SUM` 置 1，内核代码就能使用用户栈了，但这并不安全. 使用栈的前后，程序只会移动栈指针，而**不会清理栈上的数据**. 如果内核代码使用用户栈，则有可能泄露内核敏感数据到用户态，被恶意程序利用.

<img src="figures/lab4/3.png" style="zoom: 50%;" />

### 从用户态到内核态

不知道在讲什么，看得我头晕.

```assembly
csrrw rd, csr, rs1
```

等价于：

```c
rd = &csr;
*csr = rs1;
```

如果是后面的 `csrrw tp, sscratch, tp`，那么就等价于将 `tp` 与 `sscratch` 内的值互换.

> 切换流程：
>
> - **Trap 发生时**：使用 CSRRW 指令交换 `sscratch` 和 `tp`.
> - 切换栈：
>     - 把 `sp`（现在是用户栈）保存到 `user_sp`.
>     - 再把 `kernel_sp` 加载到 `sp`，切换到内核栈.
> - **在内核栈上保存 Trap 上下文**
> - **Trap 处理结束后**：
>     - 把 `tp` 保存回 `sscratch`. 
>     - 恢复 Trap 上下文时，`tp` 被恢复为进入 Trap 时的用户态的 `tp`.
>
> 因此可以在 `_traps()` 开头区分来自用户态的 Trap 和来自内核态的 Trap：
>
> - 来自用户态的 Trap：`sscratch` 中保存的是 PCB 地址，不为 0。此时需要：
>     - 切换用户栈和内核栈
>     - 交换 `sscratch` 和 `tp`
> - 来自内核态的 Trap：`sscratch` 中保存的是 0。此时：
>     - 不需要操作栈，直接使用当前的 `sp`
>     - 也不需要交换 `sscratch` 和 `tp`
>
> 注意到嵌套 Trap 一定来自内核态的 Trap，这时会**直接使用当前的 `sp`**，那么 Trap 上下文就依次保存到内核栈上了，那么：
>
> `_traps()` 的结尾也需要区分用户态 Trap 的返回和内核态 Trap 的返回，思路：
>
> - `call trap_handler` 返回后，`sp` 仍然指向最新的 Trap 上下文. 可以获取其中的 `sstatus.SPP` 位判断要返回到用户态还是内核态.
> - 如果返回到用户态：
>     - 需要切换用户栈和内核栈
>     - 需要交换 `sscratch` 和 `tp`
> - 如果返回到内核态：
>     - 不需要切换栈
>     - 不需要交换 `sscratch` 和 `tp`

> [!NOTE]
>
> `tp` 寄存器也是 Trap 上下文的一部分，这个时候要怎么保存 `tp` 寄存器呢？
>
> * **先保存通用寄存器**（例如 `t0`）到内核栈上，这样 `t0` 就腾出来可以作为临时寄存器使用了
> * **从 `sscratch` 中读出用户态的 `tp`**：执行 `csrr t0, sscratch`
> * **将用户态的 `tp` 存入内核栈**的 `tp` 槽位：执行 `sd t0, OFFSET_TP(sp)`
> * **将 `sscratch` 清零**：执行 `csrw sscratch, zero`



### Task 2: 实现用户栈与内核栈

**按照上文和下面的说明完成任务**

- **`kernel/arch/riscv/include/proc.h`：**

    - **我们提供 `struct pt_regs`，用于统一 Trap 上下文的保存格式**

    - **我们提供 `task_pt_regs(tsk)` 宏，用于获取最新的 Trap 上下文指针**

        ```c
        /**
         * @brief 获取进程的内核栈顶部的 Trap 上下文
         * @param tsk 进程
         * @return Trap 上下文指针
         */
        #define task_pt_regs(tsk)                                     \
        	((struct pt_regs *)((void *)((tsk)->stack) + PGSIZE - \
        			    sizeof(struct pt_regs)))
        ```

    - **我们提供 `user_mode(struct pt_regs *regs)` 函数用于判断 Trap 来源于用户态还是内核态**

        ````c
        static inline int user_mode(struct pt_regs *regs)
        {
        	return (regs->sstatus & SSTATUS_SPP) == 0;
        }
        ````

    - **在进程的整个生命周期中，`user_sp` 和 `kernel_sp` 都需要正确维护. 请你修改 `task_init()`、`release_task()` 和 `copy_process()` 等函数，确保它们被正确设置、拷贝和释放**

        实际上的修改：

        * `task_init`: 添加两行即可

            ```c
            	task_1->kernel_sp = _estack;
            	task_1->user_sp = NULL;
            ```

        * `release_task`:

            我怀疑是要 `free(kernel_sp)` 的，但是AI认为不应该free，实际上已经在 `free_pages(task->stack)` 做过了.

            

        * `copy_process`:

            ```c
            	...
            	// user_sp 随进程结构复制，用户栈仍映射在相同的虚拟地址
            	new_proc->kernel_sp = (char *)new_proc->stack + PGSIZE;
            	...
            ```

            这里需要注意的是，`alloc_page()` 返回的是内核栈的最低地址，而 RISC-V 的栈向低地址增长，所以空栈的初始 `sp` 要设在这一页的高地址边界.

            <img src="figures/lab4/kernel_sp.jpg" style="zoom: 20%;" />

            `(char *)` 让加法以字节为单位，所以 `+ PGSIZE` 正好跨过一页. `kernel_sp` 指向页面末尾之后的第一个地址，这个位置本身无需访问. 第一次压栈时，先减小 `sp`，写入就落在已分配的页面内.

        

- **`kernel/arch/riscv/kernel/entry.S`：** 从头到尾迷惑的一个小task，最后AI辅助完成. [Linux内核riscv entry.S分析 | Sherlock's blog](https://wangzhou.github.io/Linux内核riscv-entry-S分析/)

    - **请检查并修改 `_traps()`**

        - **确保保存和恢复的内容与 `struct pt_regs` 定义一致**

            **Tip：建议在 `entry.S` 中使用 `proc.h` 中提供的一些偏移量宏，这些宏有编译器静态检查，不容易出错**

            首先 `struct pt_regs` 是一个大小不一致的东西：

            ```c
            struct pt_regs {
            	uint64_t ra;
            	uint64_t sp; // 我觉得在这里插入 sp 就很猎奇，后面的 reg 全都要向下移动 1 B，修改起来很麻烦
            	uint64_t gp;
            	...
            	uint64_t t6;
            	/* CSR */
            	uint64_t sepc;
            	uint64_t sstatus;
            	uint64_t stval;
            	uint64_t scause;
            };
            ```

            35个寄存器，每个 8B 就变成了 280B（有一个宏定义可以用：`#define PT_SIZE_ON_STACK (35 * 8)`），而原来的空间只分配了 256B，因此有一大堆数据需要修改.

            ```assembly
            _traps:
                /* Lab4 Task2 */
                csrrw tp, sscratch, tp # CSRRW 指令交换 sscratch 和 tp
                beqz tp, .Ltrap_from_kernel
                # 当前 sp 是用户栈指针，先存入 PCB 的 user_sp
                sd sp, TASK_USER_SP(tp)
                # 从 PCB 取出 kernel_sp，切到内核栈
                ld sp, TASK_KERNEL_SP(tp)
                # 在内核栈上为 struct pt_regs 留出空间
                addi sp, sp, -PT_SIZE_ON_STACK
                sd t0, 32(sp)
                ld t0, TASK_USER_SP(tp)
                sd t0, PT_SP(sp)
                # 入口交换后，用户 tp 在 sscratch 中。取出它保存到 Trap 帧，同时清零 sscratch
                csrrw t0, sscratch, zero
                sd t0, 24(sp)
                j .Lsave_regs # 
            
            .Ltrap_from_kernel:
                csrrw tp, sscratch, tp
                addi sp, sp, -PT_SIZE_ON_STACK
                sd t0, 32(sp)
                sd tp, 24(sp)
                addi t0, sp, PT_SIZE_ON_STACK
                sd t0, PT_SP(sp)

        - **把 Trap 上下文传递给 `trap_handler()`**

            ```assembly
            .Lsave_regs:
                /* Lab1 Task3 */
                sd ra,   0(sp)
                sd gp,   16(sp)
            	...
                sd t6, 240(sp)
                
                # 将 sp + PT_<csr> 处的值写成 <csr>
                csrr t0, sepc
                sd t0, PT_SEPC(sp)
                csrr t0, sstatus
                sd t0, PT_SSTATUS(sp)
                csrr t0, stval
                sd t0, PT_STVAL(sp)
                csrr t0, scause
                sd t0, PT_SCAUSE(sp)
            
                mv a0, sp
                addi sp, sp, -8 # 保持 C 调用的栈对齐
                call trap_handler # 跳回trap.c执行函数
                addi sp, sp, 8
            ```

            我没能力写出来这些，只能批注点显示我确实读过这些 AI generated code 了.

        - **我们提供在 `_traps()` 返回路径上，根据 `sstatus.SPP` 判断返回到用户态还是内核态，并执行相应的栈切换和 `sscratch` 与 `tp` 交换的逻辑**

            下面有提到，看 git diff 也能看出来是在哪里.

        - **请你修改 `_traps()` 的开头，判断 Trap 来源于用户态还是内核态，并执行相应的栈切换和 `sscratch` 与 `tp` 交换逻辑**

            ```assembly
            ret_from_trap:
                ld a0, PT_SSTATUS(sp)
                andi a0, a0, SSTATUS_SPP # 根据 `sstatus.SPP` 判断返回到用户态还是内核态，并执行相应的栈切换和 `sscratch` 与 `tp` 交换
                bnez a0, 1f # a0 = 0 留在内核态，否则返回用户态.
                # 返回用户态
                ld a0, PT_SP(sp)
                sd a0, TASK_USER_SP(tp)
                addi a0, sp, PT_SIZE_ON_STACK
                sd a0, TASK_KERNEL_SP(tp)
            
                # 当前 tp 是 PCB 地址，先存入内核使用的 sscratch，供下次用户态陷入取回
                csrw sscratch, tp
            
                # 继续在内核态
            1:
                /* Lab1 Task3 */
                ld t0, PT_SSTATUS(sp)
                csrw sstatus, t0
                ld t0, PT_SEPC(sp)
                csrw sepc, t0
                ld ra,   0(sp)
                ld gp,   16(sp)
                // 返回用户态时，从 Trap 帧恢复陷入前的用户 tp，避免暴露 PCB 地址
                ld tp,  24(sp)
            	...
                ld t6, 240(sp)
                ld sp, PT_SP(sp)
            
                sret
            ```

            

- **`kernel/arch/riscv/kernel/trap.c`：**

    - **请你修改 `trap_handler()`：**

        - **仅接受一个参数 `struct pt_regs *regs`，表示本次 Trap 的上下文**

        - **相关的参数如 `scause`、`sepc` 等均从 `regs` 中获取**

            merge的时候实际上已经几乎改完了，少数要做的事是：

            ```c
            // 删掉末尾这行
            	...
            	csr_write(sstatus, saved_sstatus);
            	...
            ```

            <img src="figures/lab4/4.png" style="zoom: 50%;" />

> [!NOTE]
>
> **为什么在 Trap 开头不得不使用 `sscratch` 判断 Trap 来源，不能像返回时那样通过 `sstatus.SPP` 判断呢？为什么非得用 `csrrw` 指令呢？请你给出解释**
>
> 可以用 SPP，也并非必须用 `csrrw`. 区别在于入口和出口能不能直接借用寄存器`
>
> - 刚进入 Trap：寄存器还没保存，直接用 `t0` 读 `SPP` 会覆盖原来的 `t0`（这样仍然需要多一个寄存器保存 `t0` 现有的值，防止恢复之后丢失原进程的中间数据）. 如果是用户态陷入，此时 `sp` 也还指向用户栈.
> - 执行 `csrrw tp, sscratch, tp`：把原 `tp` 暂存到 `sscratch`，同时取出 `sscratch` 原来的值. 而**取出 0 表示来自内核态，取出 PCB 地址表示来自用户态，而且可以立刻用该地址找到内核栈**.
> - 返回时：寄存器已经存在 Trap 帧里，可以直接借用 `a0` 检查 `SPP`，之后再恢复原来的 `a0`.
>
> 综上，用 `csrrw` 是因为它能同时保住原 `tp`、判断来源、取到切栈所需的 PCB 地址.

编译测试成功：（重测 lab3 test）

<img src="figures/lab4/5.png" style="zoom: 70%;" />

## 加载和运行用户态程序

### 用户态程序嵌入内核

<img src="figures/lab4/elf.jpg" style="zoom: 30%;" />

应该就是这个过程.

### ELF 规范阅读

> [elf.pdf](https://refspecs.linuxfoundation.org/elf/elf.pdf)

<img src="figures/lab4/file_format.jpg" style="zoom: 30%;" />

ELF Header: 位于文件开头，

起到“地图”作用，指明文件中其他结构（段、节等）的位置与大小

```c
typedef struct {
    unsigned char e_ident[16];  // ELF 标识信息
    Elf32_Half    e_type;       // 文件类型
    Elf32_Half    e_machine;    // 目标架构
    Elf32_Word    e_version;    // 文件格式版本
    Elf32_Addr    e_entry;      // 程序入口地址
    Elf32_Off     e_phoff;      // Program Header 表偏移
    Elf32_Off     e_shoff;      // Section Header 表偏移
    Elf32_Word    e_flags;      // 架构相关标志
    Elf32_Half    e_ehsize;     // ELF Header 大小
    Elf32_Half    e_phentsize;  // Program Header 表项大小
    Elf32_Half    e_phnum;      // Program Header 表项数量
    Elf32_Half    e_shentsize;  // Section Header 表项大小
    Elf32_Half    e_shnum;      // Section Header 表项数量
    Elf32_Half    e_shstrndx;   // 字符串表所在节索引
} Elf32_Ehdr;
```

| 字段名                    | 含义                                      | 示例值                              |
| :------------------------ | :---------------------------------------- | :---------------------------------- |
| **e_flags**               | CPU 特定标志位                            | 架构定义                            |
| **e_ehsize**              | ELF Header 总字节数                       | 通常为 52 (ELF32)                   |
| **e_version**             | ELF 版本号                                | `EV_CURRENT=1`                      |
| **e_phoff**               | Program Header 表在文件中的偏移           | 用于加载阶段                        |
| **e_shoff**               | Section Header 表在文件中的偏移           | 用于链接阶段                        |
| **e_ident**               | 前 16 字节，识别 ELF 文件、字节序、ABI 等 | `0x7f 'E' 'L' 'F'`                  |
| **e_type**                | 文件类型                                  | `ET_REL=1`, `ET_EXEC=2`, `ET_DYN=3` |
| **e_phentsize / e_phnum** | 每个程序头大小 & 数量                     | 加载时遍历用                        |
| **e_shentsize / e_shnum** | 每个节头大小 & 数量                       | 链接器使用                          |
| **e_machine**             | 目标机器架构                              | `EM_386=3`, `EM_MIPS=8`             |
| **e_entry**               | 程序入口虚拟地址                          | 加载器跳转起点                      |
| **e_shstrndx**            | 节名字符串表的索引                        | 用于节名解析                        |

要点：

- **ELF Header 决定文件类型和结构布局**；
- `e_entry`、`e_phoff`、`e_shoff` 是最关键的三个指针；
- **可执行文件**关注 `Program Header`；
- **目标文件**关注 `Section Header`

Program Header:

```c
typedef struct {
    Elf32_Word p_type;   // 段类型
    Elf32_Off  p_offset; // 段在文件中的偏移
    Elf32_Addr p_vaddr;  // 段的虚拟地址
    Elf32_Addr p_paddr;  // 段的物理地址（通常未用）
    Elf32_Word p_filesz; // 文件中占用的字节数
    Elf32_Word p_memsz;  // 内存中占用的字节数
    Elf32_Word p_flags;  // 段权限标志（R/W/X）
    Elf32_Word p_align;  // 对齐要求
} Elf32_Phdr;
```

> [!NOTE]
>
> **使用 `readelf -W -l uapp.elf` 命令查看 `uapp.elf` 的 Program Header 信息。请你描述一下根据这个信息，加载器需要将哪些内容加载到内存的哪些位置，并设置什么权限？其中有些段的 `MemSiz` 为 0，意思就是这些段不需要加载到内存中**
>
> <img src="figures/lab4/6.png" style="zoom: 70%;" />
>
> 只有两个有用的 load ：
>
> ```bash
> Program Headers:
>   Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   
>   LOAD           0x001000 0x0000000000000000 0x0000000000000000 0x0023e0 0x0023e0 R E 0x1000
>   LOAD           0x004000 0x0000000000003000 0x0000000000003000 0x003000 0x003000 RW  0x1000
> 
>  Section to Segment mapping:
>   Segment Sections...
>    00     .riscv.attributes 
>    01     .text .rodata .srodata.xdigits .eh_frame 
>    02     .data 
>    03     
> ```
>
> * 第一个 `load` 是从 `uapp.elf` 开始 `offset = 0x1000`的位置，读取长度 `0x23e0` 的内容（`.text`、`.rodata`、`.srodata.xdigits`、`.eh_frame`）. 同时，会将内容 load 到 vir addr = 0x0 的位置，占据 `0x23e0` 大小的内存空间. 这段内容是 R/E，不可修改只可执行.
>
> * 第一个 `load` 是从 `uapp.elf` 开始 `offset = 0x4000`的位置，读取长度 `0x3000` 的内容（`.data`）. 同时，会将内容 load 到 vir addr = `0x3000` 的位置，占据 `0x3000` 大小的内存空间. 这段内容可以 R/W.

### Task 3: 实现 ELF加载器

这个部分思路不算特别难，但是还是写得千疮百孔，地址的处理很糟糕：

<img src="figures/lab4/elf_load.jpg" style="zoom: 20%;" />

```c
int load_elf_binary(void *file, struct task_struct *task)
{
	Elf64_Ehdr *ehdr = (Elf64_Ehdr *)file;

	/* Lab4 Task3 */
	const Elf64_Phdr *phdr = (const Elf64_Phdr *)(file + ehdr->e_phoff);
	for (Elf64_Half i = 0; i < ehdr->e_phnum; i++) {
		const Elf64_Phdr *seg = &phdr[i];
		if (seg->p_type != PT_LOAD || seg->p_memsz == 0) continue; // memsize = 0 或不是 load 指令
		// 如果该 Segment 需要加载，就根据 Segment 的信息完成内存映射和数据拷贝
		Elf64_Addr page_va = PGROUNDDOWN(seg->p_vaddr);
		Elf64_Addr page_offset = seg->p_vaddr - page_va; // 页内偏移量，需要在 memcpy 时做对齐的变量
		size_t size = PGROUNDUP(page_offset + seg->p_memsz);
		unsigned char *pages = alloc_pages(size / PGSIZE); // 根据该段的大小，从 Buddy System 中分配一些内存页

		memset(pages, 0, size);
		memcpy(pages + page_offset /*页内空间对齐*/, file + seg->p_offset, seg->p_filesz); // 把该段数据拷贝到分配的内存页中
		create_mapping(task->pgd, (void *)page_va, (void *)VA2PA(pages), size, PTE_U | flags_phdr_to_pte(seg->p_flags));
		// 在该进程的页表中建立相应的映射，设置好权限
	}

	// user stack
	// 前面的 for 循环只加载了程序的代码和数据，操作系统必须额外为新进程分配并映射一块用户栈，程序才能正常跑起来
	void *user_stack = alloc_page();
	memset(user_stack, 0, PGSIZE);
	create_mapping(/* Lab4 Task3 */task->pgd, (void *)(VM_USER_STACK_TOP - PGSIZE), (void *)VA2PA(user_stack), PGSIZE, PTE_U | PTE_R | PTE_W);

	/* Lab4 Task3 */
	struct pt_regs *regs = task_pt_regs(task);
	memset(regs, 0, sizeof(*regs));
	start_thread(regs, ehdr->e_entry, VM_USER_STACK_TOP);

	LOG_DEBUG("ELF loaded: entry = %p, PID = %d\n", (void *)ehdr->e_entry,
		  task->pid);
	return 0;
}
```

地址对齐和各种处理太麻烦了.



### 从内核态到用户态

> 用户态进程从创建到运行的整体流程：
>
> - **创建进程**：调用 `copy_process()` 创建一个新进程，并加入到进程队列
> - **加载程序**：调用 `load_elf_binary()` 加载用户态程序到新进程的内存空间，并调用 `start_thread()` 构造初始 Trap 上下文
> - **切换进程**：调度器切换到该进程时，执行 `__switch_to` 切换页表，并跳转到 `ret_from_trap()`
> - **进入用户态**：`ret_from_trap()` 设置好寄存器后执行 `sret`，进入用户态运行用户态程序



### Task 4: 运行用户态程序

虽然上面讲过了但还是不熟悉：

```c
/**
 * @brief 获取进程的内核栈顶部的 Trap 上下文
 * @param tsk 进程
 * @return Trap 上下文指针
 */
#define task_pt_regs(tsk)                                     \
	((struct pt_regs *)((void *)((tsk)->stack) + PGSIZE - \
			    sizeof(struct pt_regs)))
```

这个函数的逻辑非常简明：

> - 调用 `copy_process()` 从当前进程拷贝一个新进程
> - 调用 `load_elf_binary()` 加载用户态程序到新进程的内存空间
>     - 调用 `start_thread()` 为新进程构造一个 Trap 上下文，用于 `ret_from_trap` 返回到用户态
> - 设置新进程的 `struct thread_struct` 中的几个寄存器。
>     - `ra`：设置为 `ret_from_trap` 即可
>     - `sp`：指向初始 Trap 上下文所在的位置，因为 `ret_from_trap` 会从这里恢复寄存器

所以补3行就结束了：

```c
struct task_struct *user_mode_thread(void *file)
{
	/* Lab4 Task4 */
	struct task_struct *new_task = copy_process(current);
	load_elf_binary(file, new_task);
	new_task->thread.ra = (uint64_t)ret_from_trap;
	new_task->thread.sp = (uint64_t)task_pt_regs(new_task);
	return new_task;
}
```

此时取消掉之前的 `main.c` 里的 `user_mode_thread` 注释就能得到测试通过：

<img src="figures/lab4/7.png" style="zoom: 50%;" />



## 系统调用

### 系统调用

> * [syscall(2) - Linux manual page](https://man7.org/linux/man-pages/man2/syscall.2.html)
> * [write(2) - Linux manual page](https://man7.org/linux/man-pages/man2/write.2.html)
> * [getpid(2) - Linux manual page](https://man7.org/linux/man-pages/man2/getpid.2.html)

查看反汇编：

<img src="figures/lab4/8.png" style="zoom: 50%;" />

> [!NOTE]
>
> **以 `getpid()` 为例进行 GDB 调试，并绘制函数调用路径图描述系统调用从用户态到内核态再返回用户态的完整路径**
>
> <img src="figures/lab4/switch.jpg" style="zoom: 20%;" />
>
> - **指出相关函数**
>
>     * 用户态：`get_pid`
>     * 内核态：`syscall_handler`, `_traps`, `ret_from_trap`, `do_ecall_u`
>
> - **指出进入 `trap_handler()` 函数时，`sp`、当前进程的 `task_struct` 中的 `kernel_sp` 和 `user_sp` 分别指向哪里。**
>
>     <img src="figures/lab4/11.png" style="zoom: 50%;" />
>
>     | **指针 / 字段**      | **PID 1 地址**       | **含义**                                                     |
>     | -------------------- | -------------------- | ------------------------------------------------------------ |
>     | `current->kernel_sp` | `0xffffffd600323000` | PID 1 内核栈页高地址边界，进入 `_traps` 后由此向低地址分配   |
>     | `sp`                 | `0xffffffd600322ee0` | 当前内核栈指针：从 `kernel_sp` 减 280 字节得 `pt_regs`（`0xffffffd600322ee8`），再减 8 字节满足 C 调用栈对齐 |
>     | `current->user_sp`   | `0x3fffffffb0`       | GDB 首次 `getpid()` 时的用户栈指针；`_traps` 切栈前保存，返回用户态时恢复 |
>
> - **指出进入 `_traps` 和返回时，`sepc` 发生的变化，以及为什么会有这样的变化。**
>
>     | **阶段**                    | **sepc 与 a0 变化**                                          |
>     | --------------------------- | ------------------------------------------------------------ |
>     | 触发 `ecall`，刚进 `_traps` | 硬件将 `ecall` 地址 `0x2f4` 写入 `sepc`、`scause = 8`；用户态用 `a7` 传系统调用号、`a0~a5` 传参（本次 `getpid()` 无参，均为 `0`） |
>     | 内核处理完 `getpid()`       | `sys_getpid()` 返回 `1` 并写入 `regs->a0`；`do_ecall_u()` 将栈帧中的 `regs->sepc` 从 `0x2f4` 改为 `0x2f8` |
>     | 执行 `sret` 返回用户态      | 汇编将 `0x2f8` 写回硬件 `sepc`、恢复 `a0 = 1`；用户态从 `0x2f8` 继续执行并拿到返回值 `1` |
>
>     **为什么 `+4`**：RISC-V 中 `ecall` 指令占 **4 字节**，且该请求已完成；若仍跳回 `0x2f4`，CPU 会再次执行同一条 `ecall`
>
> - **指出用户态和内核态是如何传递参数和返回值的**
>
>     - **发起调用（用户态）**：系统调用号放 `a7`，最多 6 个参数放 `a0~a5`（`getpid()` 无参全为 `0`）；GDB 在 `ecall` 前可观测到 `a7 = 172`、`a0~a5 = 0`
>     - **读取请求（内核态）**：`_traps` 保存现场至 `pt_regs`，`do_ecall_u()` 调用 `syscall_handler(regs, regs->a7)`。因此在 `*syscall_handler` 处，当前寄存器 `a0` 为 `pt_regs` 地址、`a1` 为 `172`，原用户态 `a0` 位于 `regs->a0`
>     - **返回结果（内核 → 用户）**：`sys_getpid()` 返回 `current->pid`（`1`）并写入 `regs->a0`；返回路径从 `pt_regs` 恢复 `a0`，用户态回到 `0x2f8` 后直接从 `a0` 读取到 `1`。



### Task 5：实现 `write` 系统调用

把用户态的虚拟地址转换为物理地址：

```c
static uint64_t UVA2PA(const void *va)
{
	/* Lab4 Task5 */
	if (!user_address((void *)va)) return 0; // 判断是否是 user mode space

	const pgd_t *table = current->pgd;
	for (int level = 2; level >= 0; level--) {
		pgd_t pte = table[VA2VPN(level, va)];
		if (!(pte & PTE_V) || ((pte & PTE_W) && !(pte & PTE_R))) return 0;

		if (pte & (PTE_R | PTE_X)) {
			uint64_t pa = PTE2PA(pte);
			uint64_t offset_mask = ((uint64_t)PGSIZE << (9 * level)) - 1;
			if (!(pte & PTE_U) || (pa & offset_mask)) return 0;
			return pa | ((uint64_t)va & offset_mask);
		}
		table = (const pgd_t *)PA2VA(PTE2PA(pte));
	}
	return 0;
}
```

总之还是 `va` 根据当前进程的页表转 `pa` 的逻辑，但是还是写不完备. 

> [!NOTE]
>
> 调包 `kernel/user/src/main.c` 下的 `main()` 函数如下：
>
> ```c
> int main(void)
> {
>     char *base_addr = (char *)0xffffffd600205000;
>     int len = 100;
>     for (int i = 0; i < 20; i++) {
>         printf("\n\x1b[44m[U]\x1b[0m \x1b[31m[PID = %d]\x1b[0m\n",
>             getpid());
>         write(STDOUT_FILENO, base_addr + (i * len), len);
>         printf("\n");
>         delay(DELAY_TIME * 5);
>     }
> 
>     return 0;
> }
> ```
>
> **修改 `base_addr`：**
>
> 1. **为 `System.map` 符号表中 `_srodata` 符号所在的地址并将其填入;**
>
> 2. **为 `0x80000000`.**
>
> **然后尝试运行内核。你分别观察到了什么现象？**
>
> 1. 我这里的 `_srodata` 也是 `0xffffffd600205000`，因此：
>
>     <img src="./figures/lab4/10.png" style="zoom: 40%;" />
>
> 2. 跟上面的相比我没看出区别
>
>     
>
>         - **请你分析，这样的现象符合我们对用户态和内核态隔离的设计初衷吗？为什么会出现这样的现象？**
>                        
>     两组地址都被 `UVA2PA()` 拒绝，这符合隔离预期
>                        
>     * `_srodata` 是内核虚拟地址，超出了用户地址范围；
>    * `0x80000000` 虽然恰好是物理内存起点，但作为 write() 的参数，它是用户虚拟地址，当前进程没有映射这一页
> 
>     传递指针本身不会触发缺页异常，因为用户程序只把地址值交给了内核。当前实现的问题在于，转换失败后，`sys_write()` 仍把物理地址 0 传给 SBI，并向用户报告写入成功。如果用户能借 `write()` 读出内核数据，就违反了隔离原则.
>    
>     
>    
>         - **请你思考，如何防止这种现象的发生？并尝试给出一些解决方案。（提示：可以从地址转换方式和页表权限等方面入手）**
>                        
>     内核应通过当前进程的页表翻译用户指针，逐页检查整个缓冲区
>                        
>     对于 `write()`，内核需要读取缓冲区，因此每一页都必须有效、允许用户访问且可读，即满足 `PTE_V`、`PTE_U` 和 `PTE_R`；内核页应保持 `PTE_U=0`. 若首地址转换失败，应立即返回错误，避免调用 SBI. 对跨页数据，可以逐页验证并分段输出，也可以通过 `copy_from_user()` 安全复制到内核缓冲区，再交给 SBI，并按实际写入量返回.

测试通过：

<img src="figures/lab4/12.png" style="zoom: 50%;" />

上面那张图也许是五颜六色的文本吧.

## 验收 tips

- **在用户态下尝试读/写内核空间的数据。出现异常时，`scause` `stval` `sepc` 分别应代表什么？**

    **`scause` 记发生了什么错误，`stval` 记想访问哪个地址，`sepc` 记哪条指令出了错。**

    一条读内存的指令涉及两个地址。比如，用户程序执行到 `0x330`，这里放着一条读指令。它想读取内核地址 `0xffffffd60021a000` 上的数据。这个内核页只允许内核访问，所以 CPU 停下这条指令，进入内核，并记下以下信息：

    ```bash
    (gdb) i r sepc stval scause
    ```

    | 观察项                 | 第一次实验：读内核数据     | 第二次实验：写内核数据     |
    | ---------------------- | -------------------------- | -------------------------- |
    | `scause`（出了什么错） | `13`（`0xd`），读页故障    | `15`（`0xf`），写页故障    |
    | `stval`（想访问哪里）  | `0xffffffd60021a000`       | `0xffffffd60021a000`       |
    | `sepc`（哪条指令出错） | `0x330`，这里是读指令 `ld` | `0x310`，这里是写指令 `sd` |

    两次访问同一块数据，所以 `stval` 一样。读和写发生在两条不同的指令上，所以 `sepc` 不同

    

- （√）**根据 `_sramdisk` 找到被保存到内核中的文件二进制内容，并且找出elf的文件头结构的信息**

    ```bash
    b start_kernel
    x/16bx &_sramdisk # x examine memory, 16 units, b byte, x hex, address &_sramdisk symbol
    ```

    <img src="figures/lab4/13.png" style="zoom: 50%;" />

    看上面的内容提到：

    | 字段名                    | 含义                                      | 示例值                              |
    | :------------------------ | :---------------------------------------- | :---------------------------------- |
    | ...                       | ...                                       | ...                                 |
    |                           | <下面的是 `_sramdisk` 开始的字段>         |                                     |
    | **e_ident**               | 前 16 字节，识别 ELF 文件、字节序、ABI 等 | `0x7f 'E' 'L' 'F'`                  |
    | **e_type**                | 文件类型                                  | `ET_REL=1`, `ET_EXEC=2`, `ET_DYN=3` |
    | **e_phentsize / e_phnum** | 每个程序头大小 & 数量                     | 加载时遍历用                        |
    | **e_shentsize / e_shnum** | 每个节头大小 & 数量                       | 链接器使用                          |
    | **e_machine**             | 目标机器架构                              | `EM_386=3`, `EM_MIPS=8`             |
    | **e_entry**               | 程序入口虚拟地址                          | 加载器跳转起点                      |
    | **e_shstrndx**            | 节名字符串表的索引                        | 用于节名解析                        |

    ```c
    typedef struct {
    	unsigned char e_ident[EI_NIDENT];
    	Elf64_Half e_type; 		// 2B
    	Elf64_Half e_machine; 	// 2B
    	Elf64_Word e_version;	// 4B
    	Elf64_Addr e_entry;		// 8B
    	Elf64_Off e_phoff;
    	Elf64_Off e_shoff;
    	Elf64_Word e_flags;
    	Elf64_Half e_ehsize;
    	Elf64_Half e_phentsize;
    	Elf64_Half e_phnum;
    	Elf64_Half e_shentsize;
    	Elf64_Half e_shnum;
    	Elf64_Half e_shstrndx;
    } Elf64_Ehdr;
    ```

    ```bash
    p/x *(Elf64_Ehdr *)&_sramdisk
    ```

    <img src="figures/lab4/14.png" style="zoom: 50%;" />

    ` e_machine = 0xf3` 表示 RISC-V，`e_entry = 0x0` 表示这个用户程序的入口虚拟地址是 `0x0`.

    

- （√）**trap处理中，什么情况下需要使 `sepc += 4`？如果去掉会发生什么？**

    **在本实验中，用户程序执行 `ecall` 请求系统调用，内核处理完后，要把保存的 `sepc` 加 4，再返回用户态.**

    以 `getpid()`（查询当前进程号）为例：

    ```bash
    riscv64-linux-gnu-objdump -d --disassemble=getpid kernel/user/uapp.elf
    ```

    | 用户程序地址 | 这个位置要做什么                 |
    | ------------ | -------------------------------- |
    | `0x2f4`      | 执行 `ecall`，进入内核请求进程号 |
    | `0x2f8`      | 系统调用结束，继续执行下一条指令 |

    CPU 进入内核时，保存的是 `ecall` 自己的地址 `0x2f4`. **如果去掉 +4**，返回后又会执行 `0x2f4` 的同一条 `ecall`，于是再次进入内核，用户程序一直走不到下一条指令. 实验中用 GDB 把返回地址改回 `0x2f4`，确实立即又看到了一次系统调用异常（`scause = 8`）.

    ```bash
    (gdb) b *0x2f4 # ecall
    (gdb) c
    ...
    (gdb) ni 1
    ```

    <img src="figures/lab4/15.png" style="zoom: 50%;" />

    <center>右侧窗口一直循环往复快速滚动</center>

    时钟中断时应保留原恢复地址. 对于可以修复的缺页异常，也要保留原地址，让 CPU 修好映射后重试那次访存.

    

- （√）**找到用户进程的`ecall`指令并打断点，再在内核中的`syscall_handler`处打断点。两处断点中，各寄存器是否相同，系统调用参数分别存到了哪里？**

    注意到 `kernel/user/src/syscall.c` 中有 `getpid / write / fork` 3种，write接口是 `write(int fd, const void *buf, size_t count)`.

    ```bash
    $ gdb-multiarch -q kernel/user/uapp.elf # -q 表静默启动，不输出某些信息
    ...
    (gdb) disassemble write
    Dump of assembler code for function write:
       0x000000000000030c <+0>:     addi    sp,sp,-16
       0x0000000000000310 <+4>:     sd      ra,8(sp)
       0x0000000000000314 <+8>:     sd      s0,0(sp)
       0x0000000000000318 <+12>:    addi    s0,sp,16
       0x000000000000031c <+16>:    li      a7,64
       0x0000000000000320 <+20>:    li      a3,0
       0x0000000000000324 <+24>:    li      a4,0
       0x0000000000000328 <+28>:    li      a5,0
       0x000000000000032c <+32>:    ecall 			# 把这行的 32c 记下来
       0x0000000000000330 <+36>:    ld      ra,8(sp)
       0x0000000000000334 <+40>:    ld      s0,0(sp)
       0x0000000000000338 <+44>:    addi    sp,sp,16
       0x000000000000033c <+48>:    ret
    End of assembler dump.
    ```

    然后切回到 gdb 中：

    ```bash
    (gdb) b *0x32c
    ...
    (gdb) b *syscall_handler
    Breakpoint 2 at 0xffffffffd6002020bc: file syscall.c, line 60.
    (gdb) c
    ...
    (gdb) i r pc sp a0 a1 a2 a7
    ```

    此时地址在 `0x32c` 上，寄存器值：

    | 寄存器 | 用户态实测值 | 含义                             |
    | ------ | ------------ | -------------------------------- |
    | a7     | 0x40，即 64  | write 的系统调用号               |
    | a0     | 1            | 第一个参数 fd，1 表示标准输出    |
    | a1     | 0x1e80       | 第二个参数 buf，用户缓冲区的地址 |
    | a2     | 0x18，即 24  | 第三个参数 count，要写的字节数   |

    

## 总结

很累人，在下午做这个lab的时候收到了lab6新增的消息，但是上周看到lab5的末尾说常规部分已经结束了，因此大感困惑.

另外记录几个本该lab1就记下来的点：

| inst            | 在这个实验环境里实际做什么                                   |
| --------------- | ------------------------------------------------------------ |
| `gdb`           | 启动系统自带的 GDB. 容器 GDB 支持 x86，不支持 RISC-V，会把实验程序里的机器码按 x86 指令解读 |
| `gdb-multiarch` | 启动支持多种目标架构的 GDB. 加载实验的 ELF 文件后，它能识别 RISC-V，正确显示 `ecall` 等指令 |
| `make gdb`      | 执行项目里名叫 `gdb` 的 Makefile 规则，实际启动的就是 `gdb-multiarch`，并连接 QEMU |

`break` 与 `thbreak` （Temp Hardware break）：

| 特性         | `break` (软件断点)                                           | `thbreak` (临时硬件断点)                                     |
| :----------- | :----------------------------------------------------------- | :----------------------------------------------------------- |
| **实现机制** | **软件断点**。GDB 通过临时替换目标地址的指令来实现，会**修改程序代码**。 | **硬件断点**。依赖 CPU 的调试寄存器（Debug Registers）来触发中断，**不修改程序代码**。 |
| **生命周期** | **永久**。除非手动删除（`delete`）或禁用（`disable`），否则断点会一直存在。 | **临时**。在**第一次**被命中后，GDB 会自动**删除**该断点。   |
| **适用场景** | 绝大多数常规调试场景。                                       | **特殊场景**，如调试**只读存储器（ROM/EPROM）** 中的代码，或代码段**无法被修改**的情况。 |
| **数量限制** | **几乎无限制**。受系统内存限制，可以设置成千上万个。         | **严格受限**。数量取决于 CPU 架构，通常**只有 4 个**（x86/ARM 常见）或更少。 |
| **命令来源** | GDB 基础命令。                                               | 是 `hbreak`（硬件断点）的临时版本。                          |
