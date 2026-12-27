# Lab5: 缺页异常与 Fork 机制

[TOC]

> 实验文档地址：[Lab 5: 缺页异常与 Fork 机制 - ZJU OS](https://os.pages.zjusct.io/fa26/doc-shoulidan/lab5/)
>
> 在 Lab2 的“进程生命周期”一节中，同学们已经了解了 Unix 进程模型将进程的创建分为 `fork()` 和 `exec()` 两个步骤. 本实验将**实现其中的 `fork()` 机制，让进程能够复制自身**.

## 环境配置

> Lab5 一共有四个测试需要通过：
>
> - Lab4 的测试程序，它会复制多份然后同时运行，并且同时还有一个内核线程在运行，用于测试用户、内核态混合调度下的正确性
> - Lab5 Copy-On-Write 测试程序
> - Lab5 斐波那契数组测试程序
> - Lab5 多次 Fork 测试程序
>
> 实验过程中，你可以自己选择调整 `main.c` 中创建的进程，只运行部分测试程序以节省调试时间. 最后提交时，autograder 要求按上面的流程完成所有测试

> Lab4 的 `write()` 系统调用其实存在严重的 Bug. 同学们应当能够理解，虚拟内存中连续的虚拟地址不一定映射到连续的物理地址上. 如果 `write()` 调用中传入的缓冲区跨页，那么 Lab4 的实现里面，OpenSBI 会输出一些正确的内容，随后的行为无法预知，取决于遇到什么数据. 
>
> 为了解决该问题，我们引入了 `copy_from_user()`，用于从用户空间复制数据到内核空间. Lab4 实现的 `UVA2PA()` 直接删去. 

> 引入了 `PANIC()` 宏，它的功能很简单：当内核遇到无法处理的错误时，调用该宏输出错误信息并进入无限循环，便于调试查看情况. 

## Part 1: 虚拟内存区域（VMA）

### 笔记1： VMA

隐隐感觉期末机考还是会出一个循环链表来手搓的，这是第二次遇见链表了，上一次是 lab2 的 **侵入式双向循环链表的实现**.

<img src="./figures/lab5/1.png" alt="1" style="zoom: 67%;" />

结构定义：

```c
struct vm_area_struct {
    struct list_head list;
    uint64_t vm_start; /**< 虚拟内存起始地址 */
    uint64_t vm_end;   /**< 虚拟内存结束地址 */
    uint64_t vm_flags; /**< 权限标志 */
    /* 文件映射相关信息 */
    void *vm_file; /**< 文件指针 */
    uint64_t vm_filesz; /**< 文件大小 */
    uint64_t vm_pgoff; /**< 文件内偏移 */
};
```

> 我们把 VMA 和页表这些用于内存管理的数据结构组合为 `mm_struct` 结构体嵌入到 `task_struct` 中：
>
> ```c
> // kernel/arch/riscv/include/proc.h
> struct mm_struct {
>     pgd_t *pgd; /**< 根页表 */
>     struct list_head mmap; /**< VMA 链表 */
> };
> ```



### Task 1: 实现 VMA

这个不难，但是我第一次写反正细节是错了2个：

```c
struct vm_area_struct *find_vma(struct mm_struct *mm, uint64_t addr)
{
	/* Lab5 Task1 */
	struct list_head *head = &mm->mmap;
	struct list_head *p = head;
	struct vm_area_struct* vma;
	list_for_each(p, head){ // 反正就是看懂上面的函数的遍历操作然后对着改一改就行了.
		vma = list_entry(p, struct vm_area_struct, list);
		if (addr >= vma->vm_start && addr < vma->vm_end) { // 注意不是 <= ，因为
			return vma;
		}
	}
	return NULL;
}

/**
 * @brief 创建内存映射
 * @param mm 内存管理结构体
 * @param addr 映射起始地址
 * @param len 映射长度
 * @param vm_pgoff 偏移量
 * @param vm_filesz 文件大小
 * @param flags 映射标志
 * @param file 文件指针
 * @return 映射起始地址
 */
uint64_t do_mmap(struct mm_struct *mm, uint64_t addr, uint64_t len,
		 uint64_t vm_pgoff, uint64_t vm_filesz, uint64_t flags,
		 void *file)
{
	...
	struct vm_area_struct *vma = kmem_cache_alloc(vma_cache);

	/* Lab5 Task1 */
	... // 省略一些赋值.
	struct list_head* head = &mm->mmap;
	struct list_head* p = head;
	
	list_for_each(p, head) {
		struct vm_area_struct *cur = list_entry(p, struct vm_area_struct, list);
		if (vma->vm_start <= cur->vm_start) // 只要找到第一个满足此条件的就能插入.
			break;
	}
	list_add_tail(&vma->list, p);
	return vma->vm_start;
}
```

然后去增加3个初始化/清理就行了.

## Part 2：按需分页加载（Demand Paging）

### 笔记2

感觉也没有什么特别要提炼出来的东西：

> VMA 的引入让一个虚拟地址多了一种新的状态——**已分配但未映射**，可以想象的是，当我们实现用户态程序的按需加载，它在第一次访问某个地址时，由于页表项未映射，肯定也会触发缺页异常. 
>
> 在 RISC-V 架构下，我们有如下三种缺页异常：
>
> | Interrupt | Exception Code | Description            |
> | :-------: | :------------: | :--------------------- |
> |     0     |       12       | Instruction Page Fault |
> |     0     |       13       | Load Page Fault        |
> |     0     |       15       | Store/AMO Page Fault   |

<img src="./figures/lab5/2.jpg" alt="1" style="zoom: 25%;" />

> 在本次实验中，我们将在 `trap.c` 中实现 `do_page_fault()` 函数，它会捕获所有的缺页异常，并通过一些方式区分按需加载和非法访问的情况，并进行相应的处理. 而区分方法也非常简单，那就是**检查缺页异常发生时的地址是否在某个 VMA 范围内**. 如果在，就说明这是一个合法的按需加载请求，我们就根据 VMA 的信息来加载对应的页面；如果不在，就说明这是一个非法访问，我们就进行相应的错误处理

### Task 2: 实现缺页异常处理

不知道在写什么，逻辑很痛苦：

```c
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
		...		
		// Demand Paging：PTE 不存在或无效
		LOG_DEBUG("Demand Paging at 0x%lx\n", bad_addr);
		/* Lab5 Task2 */
		uint64_t page_va = PGROUNDDOWN(bad_addr);
		uint8_t *page = alloc_page();
		memset(page, 0, PGSIZE);
		
		if (vma->vm_file) {
			uint64_t start = MAX(page_va, vma->vm_start);
			uint64_t file_end = vma->vm_start + vma->vm_filesz;
			uint64_t end = MIN(page_va + PGSIZE, file_end);
			if (start < end) {
				memcpy(page + (start - page_va),
				       (const uint8_t *)vma->vm_file + vma->vm_pgoff + (start - vma->vm_start), // 这行我实在是写不对，因为上面的结构体变量没搞清楚
				       end - start);
			}
		}

		uint64_t perm = PTE_U | flags_vma_to_pte(vma->vm_flags);
		create_mapping(pgtbl, (void *)page_va, (void *)VA2PA(page), PGSIZE, perm);
		asm volatile("sfence.vma" ::: "memory");
		if (perm & PTE_X)
			asm volatile("fence.i" ::: "memory");
	}
```

就算记下来了后面还是写不出来吧.

<a id="page-fault"></a><img src="./figures/lab5/3.jpg" alt="1" style="zoom: 33%;" />

<center>实际上这张图片是有一点问题的，一个file可能需要很多page来容纳</center>

然后去修改 `binfmt_elf.c` 中的映射：

```c
	// 在循环里登记 ELF 段	
	do_mmap(&task->mm, seg->p_vaddr, seg->p_memsz, seg->p_offset, seg->p_filesz, flags_phdr_to_vma(seg->p_flags), file);
	...
	// user stack
	uint64_t user_stack_size = PGSIZE;
	do_mmap(/* Lab5 Task2*/ &task->mm, VM_USER_STACK_TOP - user_stack_size, user_stack_size, 0, 0, VM_READ | VM_WRITE, NULL);
```

注意 `start_thread()` 把初始 `sp` 设为 `VM_USER_STACK_TOP`，由于栈向低地址增长，所以这一页覆盖 `[VM_USER_STACK_TOP - PGSIZE, VM_USER_STACK_TOP)`.

测试结果：

<img src="figures/lab5/4.png" style="zoom:50%;" />

## Part 3：Fork 机制

### 笔记3

> 当用户态进程调用 `fork()` 时，内核会为该进程创建一个几乎一模一样的新进程，调用 fork 的进程一般被称为父进程，而新创建的进程被称为子进程. 当 fork 完成，两个进程的**内存、寄存器、PC** 等状态都是一样的；但它们具有**不同的 PID 和虚拟内存映射**，在 fork 完成后会各自独立运行，互不干扰.
>
> fork 调用之前和之后会发生什么：
>
> - **调用之前**：fork 总是由父进程通过**系统调用**的方式发起，我们已经在 Lab4 中实现了系统调用的相关机制. 
> - **调用之后**：父进程沿着正常的系统调用路径结束 `sys_clone()`，并返回子进程的 PID；子进程继承父进程的状态，被加入调度队列，就像其他进程一样等待被调度运行，并在被调度时开始执行并返回 0. 
>
> 那么，`sys_clone()` 具体应该做些什么呢？关键的有如下几点：
>
> 1. **创建新进程：**调用 `copy_process()` 创建一个新的 `task_struct`，它应该继承父进程的所有状态，包括寄存器、内存空间等. 
>
>     如果你之前的实现正确，那么 `copy_process()` 已经帮助你完成了进程拷贝的全部工作. 你只需要在 `sys_clone()` 中调用它即可. 为了帮助同学们确认这一点，下面是一些需要注意的点：
>
>     - 你需要**深拷贝**父进程的整个 `task_struct`，包括它的内核栈 `stack`、页表 `mm.pgd`、虚拟内存区域 `mm.mmap`. 
>     - 你需要为新进程分配一个新的 PID，并将新进程添加到全局的进程列表 `task_list` 中
>
> 2. **伪装成普通进程**：新进程的 `sp`, `ra` 等关键寄存器应该被设置为合适的值，使得它在被调度时能够像普通进程一样运行，而不是从 `sys_clone()` 返回
>
>     * 你需要**正确设置新进程的 `thread->sp, thread->ra`**. 这很容易理解，因为新进程的第一次运行时刻是被调度器调度时，调度器通过 `switch_to()` 切换到新进程的 `ra` 和 `sp`，然后 `ret` 到 `ra` 指向的位置运行
>     * 你需要**正确设置新进程的 `sepc`**. 这也很容易想到，因为**父子进程状态一致**，从 Lab4 我们已经知道系统调用返回时 `sepc` 应当指向 `ecall` 的下一条指令地址
>
> 3. **返回值的设置**：父进程和子进程在 `fork()` 返回时应该有不同的值，父进程返回子进程的 PID，而子进程返回 0. 父进程返回子进程的 PID，我们直接通过设置 `sys_clone()` 的返回值即可；而子进程返回 0，同学们需要找到合适的位置进行设置.  当我们按照顺序完成上述三点后，fork 的实现就完成了. 

> [!NOTE]
>
> fork 炸弹的原理是：
>
> ```bash
> :(){ :|:& };: # 等价于：
> ######################
> :() {
>     : | : &
> }
> :
> ```
>
> 其中 `:` 就是一个函数名称，内容是在函数体内调用自己2次并利用 `&` 放入后台进程中，声明完后执行自己. 这样会导致大幅膨胀.

### Task 3: 实现 fork 机制

按照上面给出的指导，大致写了一下：

```c
long sys_clone(const struct pt_regs *regs)
{
	// 第一点：copy_process() 已经完成了进程拷贝的全部工作
	struct task_struct *new_task = copy_process(current);

	/* Lab5 Task3 */
	// 第二点：新进程的第一次运行时刻是被调度器调度时，调度器通过 switch_to() 切换到新进程的 ra 和 sp，
	// 然后 ret 到 ra 指向的位置运行
	struct pt_regs *child_regs = task_pt_regs(new_task); // 获取进程的内核栈顶部的 Trap 上下文
	*child_regs = *regs;
	child_regs->a0 = 0;    // 子进程返回 0 的合适位置
	child_regs->sepc += 4; // 正确设置新进程的 sepc.
	// 操作系统的“上下文” 这个词很奇怪，感觉是地址、状态、寄存器等等一切环境.
	new_task->thread.sp = (uint64_t)child_regs;
	new_task->thread.ra = (uint64_t)ret_from_trap;

	LOG_INFO("fork new process [pid = %" PRIu64 "]\n", new_task->pid);
	// 第三点：父进程返回子进程的 PID，我们直接通过设置 sys_clone() 的返回值即可
	return new_task->pid;
}
```

一开始没有想到 `task_pt_regs` 这个函数，询问了AI才知道.

可以利用这个宏定义来获取进程的内核栈顶部的 Trap 上下文（否则根本不知道怎么获取），然后将 `thread.sp` 设置成这个 `child_regs`，`thread.ra` 设置成 `ret_from_trap` 即可正常返回.



### Task 4: Copy-on-Write

> 写时复制的核心思想是进一步延后分配页面、拷贝内容的时机，**在 fork 时不立即复制父进程的内存页，而是让父子进程共享这些内存页，直到其中一个进程尝试修改某个内存页时，才真正地为该页创建一个副本**. 它在提升 fork 性能的同时也减少了内存资源的消耗，是操作系统中一个很重要的优化.

* **CoW时机**：创建页的时机是**当某个进程尝试写入一个共享页时**，现在我们创建页都是在缺页异常处理时进行的，因此写时复制也应该在**缺页异常**中进行判断和处理
* **让进程尝试写入一个共享页时触发缺页异常**：可以**将进程的相关页表项设置为只读**，这样当进程尝试写入该页时，就会触发一个**Store Page Fault**，从而进入缺页异常处理流程

`trap.c` 中：

```c
if (ptep && (*ptep & PTE_V)) {
		if (scause == SCAUSE_SPF) { // CoW：PTE 存在且有效，写缺页错误
			...
			/* Lab5 Task4 */
			void *old_page = (void *)PA2VA(PTE2PA(*ptep));
			uint64_t ref_nums = refcnt_page(old_page);
			if (ref_nums == 1) {
				// 直接将该页表项设置为可写，而不需要进行页面复制
				*ptep |= PTE_W;
			} else if (ref_nums > 1) {
				// 分配一个新的物理页面，将原页面的内容复制到新页面中
				int* page = alloc_page();
				if (!page) goto bad;
				memcpy(page, old_page, PGSIZE);
				// 更新当前进程的页表项，将该page对应的虚拟地址映射到新页面，并设置为可写
				*ptep = (*ptep & ~PTE_PPN)/*清空PPN内容*/ | PTE_PA2PPN(VA2PA(page)) | PTE_W; // 这一行挺有必要记住的
				put_page(old_page);
			} else {
				goto bad;
			}
			// 修改页表后记得使用 sfence.vma
			asm volatile("sfence.vma" ::: "memory");
		} else {
			...
		}
```

 这一行挺有必要记住的：

```c
*ptep = (*ptep & ~PTE_PPN)/*清空PPN内容*/ | PTE_PA2PPN(VA2PA(page)) | PTE_W;
```

`vm.c` 中：

```c
			...
			for (uint64_t k = 0; k < PGSIZE / sizeof(*old_level0); k++) {
				pgd_t leaf = old_level0[k];
				if (!(leaf & PTE_V)) continue;

				// 为新页表分配 leaf page，并让新 L0 页表的第 k 项指向它
				void *old_page = (void *)PA2VA(PTE2PA(leaf));
				get_page(old_page);
				leaf &= ~PTE_W; // 将父进程的相关页表项设置为只读
				old_level0[k] = leaf;
				new_level0[k] = leaf;
				asm volatile("sfence.vma" ::: "memory");
			}
			...
```

至此终于绷不住了，改不动逻辑.

改完发现还是 fail 1 test，AI对此的评价是：

> 用户态 printf() 分多次调用 write()，而系统调用和页分配的 DEBUG 日志插进了用户输出。评分器等不到完整的 CoW 测试字符串，超时后又因调用不存在的 QemuGdbSession.fail() 报出 AttributeError，掩盖了超时原因

疑似是先前lab提到的方便调试的提示，反而在此lab坑了我.

通过结算：

```bash
make -C kernel -j$nproc
uv --project autograder run autograder --lab 5 --
```

<img src="figures/lab5/5.png" style="zoom:50%;" />

## 思考题

1. **展示你在 page fault 的时候拷贝 ELF 程序内容的逻辑**

    看上面[最长的那张图](#page-fault). 虽然画得略乱.

    

2. **在 `sys_clone()` 中，怎么给子进程的用户栈，内核栈赋值？怎么让子进程的返回值为0？**

    * 使用 `task_pt_regs` 宏定义，来获取进程的内核栈顶部的 Trap 上下文，从而直接修改 `a0`, `sepc`：

        ```c
        	struct pt_regs *child_regs = task_pt_regs(new_task); // 获取进程的内核栈顶部的 Trap 上下文
        	*child_regs = *regs;
        	child_regs->a0 = 0;    // 子进程返回 0
        	child_regs->sepc += 4; // 正确设置新进程的 sepc.
        ```

        对于用户栈，使用以下语句直接对结构体内的成员变量赋值：

        ```c
        new_task->thread.sp = (uint64_t)child_regs;
        new_task->thread.ra = (uint64_t)ret_from_trap;
        ```

    * 对 `child_regs` 的 `a0` 赋值为 0.

        

3. **为什么需要为子进程 `pt_regs.sepc` 手动加四，而父进程可以沿 `do_ecall_u()` 的返回路径继续执行？如果子进程不加四，会出现什么现象？**

    - 父进程沿原来的调用链返回，`sys_clone()` 返回子进程 PID，`syscall_handler()` 把它写入父进程的 `a0`，**`do_ecall_u()` 会执行 `regs->sepc += 4`，跳过这条 4 字节的 ecall**；

        ```c
        // trap.c
        void do_ecall_u(struct pt_regs *regs)
        {
        	syscall_handler(regs, regs->a7);
        	regs->sepc += 4;
        }
        ```

    - 子进程在 `sys_clone()` 内就复制了父进程的 `pt_regs`，此时复制到的还是 ecall 的地址. 子进程第一次被调度时是从 `ret_from_trap` 直接恢复自己的寄存器并执行 sret，不会经过 `do_ecall_u()` 里的+4. 

        因此 `sys_clone()` 要提前 `child_regs->sepc + 4`（否则 `sret` 后会重新执行同一条 ecall，再次进入 `sys_clone()` 创建一个子进程，而新的子进程仍会重做同样的事，形成一串 fork）.

        

4. **阐述 `completion` 机制使进程等待另一个进程实现的过程**

    completion 让进程 A 等待进程 B 发出一个完成通知，A 和 B 通过同一个 `common_comp` 关联起来.

    1. A 登记要等的事件。 A 把 B 的 `wait_comp` 设为 `&common_comp`，然后自己调用 `wait_for_completion(&common_comp)`. completion 的 done 记录尚未被消费的通知次数，waiter 记录当前的等待者；
    2. A 睡眠，让出 CPU。 如果 `done == 0`，`wait_for_completion()` 就把 A 登记为 waiter，把 A 的状态设为 `TASK_SLEEPING`，再调用 `schedule()`. 调度器只选择 `TASK_RUNNING` 的任务，所以 A 会暂停执行；
    3. B 退出，发出通知。 B 在 do_exit() 中发现自己的 `wait_comp` 已设置，于是调用 `complete()`. 它先给 done += 1，再把等待者 A 的状态改回 `TASK_RUNNING`. A 此时可以被调度，什么时候真正运行由调度器决定；
    4. A 恢复执行，消费通知。 A 下次被调度时，从 `schedule()` 返回并重新检查 done，发现 `done > 0` 后 `-=1`，退出 `wait_for_completion()`，继续执行等待之后的代码；

    如果 B 先退出、A 后调用等待，`complete()` 仍会把通知记在 done 里. A 看到 `done > 0` 就直接消费并返回，省去睡眠. 检查和更新 done、waiter 等状态时，代码通过保存并关闭本地中断来保护这些操作. 当前实现每个 completion 同时只登记一个等待者.

    

5. **画图展示 `lab5_mfork.c` 里面进程创建的过程**

    核心代码是：

    ```c
    int var = 0;
    
    pid_t p1 = fork();
    if (p1 == 0) {
    	fork(); // Split again
    	fork(); // And again -> Create multiple references
    	for (int k = 0; k < 6; k++) {
            printf(LOG_PREFIX "[PID = %d] var = %d\n", getpid(),
    			       var++);
    		delay(CLOCKS_PER_SEC / 10 * (1 + rand() % 5));
        }
    }
    ```

    过程：

    <img src="figures/lab5/6.jpg" style="zoom:20%;" />



## 验收 tips

### 按需分页加载

1. **指定一个用户虚拟地址，调用 `find_vma(&current->mm, addr)` 并展示返回的 VMA. 说明 ELF、VMA 和 PTE 三种权限标志的对应关系**

    这里我**指定用户虚拟地址 `0x0`**，调用 `find_vma` 来查看权限：

    ```bash
    tb do_page_fault
    c
    p *find_vma(&((struct task_struct *)$tp)->mm, 0)
    ```

    此时已经在内核态，`$tp` 指向 `current`，所以这就是 `find_vma(&current->mm, 0)`，实测返回的 VMA 中：

    ```c
    $1 = {list = {next = 0xffffffffd60035b060, prev = 0xffffffffd600353378}, vm_start = 0, vm_end = 10192, vm_flags = 5, vm_pgoff = 4096, vm_filesz = 10192, vm_file = 0xffffffffd60020802d}
    ```

    <img src="figures/lab5/12.jpg" style="zoom:20%;" />
    
    故这里的 `vm_flags = 5` 表示可以 read + exec. 题外话， `vma.h` 中的函数 `flags_vma_to_pte`能转换 flags.
    
    

2. **在 `do_page_fault()` 设置断点，展示第一个用户程序首次取指时的 `scause`、`sepc` 和 `stval`，确认其为指令缺页异常（`scause = 12`）. 展示处理前后对应 PTE 的变化及 `create_mapping()` 的映射地址和权限**

   在上面的演示完成之后继续做：
   
   ```bash
   (gdb) p $scause
   $1 = 12
   (gdb) p $sepc
   $2 = 0
   (gdb) p $stval
   $3 = 0
   ```
   
   利用此函数：
   
   ```c
   // 从进程的根页表 pgd 出发，
   // 找到虚拟地址 va 对应的末级页表项（PTE），并返回这条页表项的地址
   uint64_t *walk_pgd(uint64_t *pgd, uint64_t va) {...}
   ```
   
   ```bash
   p walk_pgd(((struct task_struct *)$tp)->mm.pgd, 0)
   
   tb create_mapping
   c
   i args
   fin
   p/x *walk_pgd(pgtbl, 0)
   ```
   
   <img src="figures/lab5/7.png" style="zoom:50%;" />
   
   <img src="figures/lab5/8.png" style="zoom:50%;" />
   
   实测结果：
   
   | 查看项              | 结果                                                        |
   | ------------------- | ----------------------------------------------------------- |
   | scause              | 12，指令缺页                                                |
   | sepc / stval        | 都是 0x0，即首次取指地址                                    |
   | 映射前 `walk_pgd()` | 返回空指针，末级 PTE 还不存在                               |
   | `create_mapping()`  | `va = 0x0，pa = 0x80364000，size = 4096，perm = 26（0x1a）` |
   | 映射后的 PTE        | `0x200d90db`，有效，带 U/R/X，无 W                          |



### Fork 与 COW

1. **使用 GDB 各自追踪一次父进程 `sys_clone` 之后父子进程的返回路径，并解释有何差异**

    ```bash
    tb sys_clone
    c # 会等待大约 10-20s
    hb *($sepc + 4)
    c
    p $a0 # 当前停在父进程，9 是它创建的子进程的 PID
    c
    p $a0 # 当前停在子进程，0 是子进程看到的 fork() 返回值。这个子进程自己的 PID 仍然是 9，调用 getpid() 就能看到
    ```

    差异：两次都停在 `0x1ec0`，第一次 `a0 = 9`，是父进程返回的子 PID；第二次 `a0 = 0`，是子进程的返回值.

    <img src="figures/lab5/9.png" style="zoom:50%;" />

    原因：

    - 父进程沿原系统调用路径返回，`sys_clone()` 返回子 PID，`syscall_handler()` 将结果写入父进程的 `regs->a0，do_ecall_u()` 将父进程的 sepc 加 4；
    - 子进程有自己的 trap 帧，`sys_clone()` 复制父进程的帧后，将子进程的 a0 设成 0，sepc 加 4. 第一次被调度时，从设置好的 `ret_from_trap` 恢复寄存器，再用 sret 进入用户态.

    

2. **用 GDB 追踪一次引用计数大于 1 的 COW 写缺页，以及一次引用计数等于 1 的 COW 写缺页. 阐释程序在行为上有何区别**

    ```bash
    tb trap.c:147
    tb trap.c:150
    c
    p ref_nums # =2，说明是 COW 写缺页
    p/x bad_addr # 打印 16 进制下的 bad_addr
    set $t = ptep
    p *$t
    fin
    p *$t
    ```

    | 指令解释      | 作用                                                         |
    | ------------- | ------------------------------------------------------------ |
    | tb trap.c:147 | 在 `*ptep |= PTE_W` 处设临时断点。引用计数为 1 时，直接给原页加写权限，不会做其余的操作 |
    | tb trap.c:150 | 在 `alloc_page()` 处设临时断点。引用计数大于 1 时，分配新页并复制原页 |
    | c             | 继续运行，先进入哪个分支就在哪个断点停下. 该临时断点命中后会自动删除，另一个还在 |
    | p ref_nums    | 用十进制打印物理页的引用计数，确认这次停在哪种情况（实际上不必要，因为有自动出现的 layout src，源码停留处是直接可读的） |
    | p/x bad_addr  | 打印触发写缺页的用户虚拟地址                                 |
    | set $t = ptep | 把页表项的地址存到 GDB 变量$t，这样函数返回后仍能访问这同一项 |
    | p *$t         | 解引用，打印处理前的 PTE 值                                  |
    | finish        | 运行到当前的 `do_page_fault()` 返回，停在调用者里，此时 PTE 已更新 |
    | p *$t         | 再打印同一个 PTE，查看更新结果                               |

    <img src="figures/lab5/11.png" style="zoom:50%;" />
    
    <img src="figures/lab5/10.png" style="zoom:50%;" />
    
    此时继续按 `c` 会进入 `ref_nums = 1` 的情况. 进入了相同的 `bad_addr`，由于
    
    <img src="figures/lab5/12.png" style="zoom:50%;" />



## 总结

轻松了一点但不多，总计花了1天完成，算是用时较少的一次，但还是写得乱七八糟.

`finish` 这个gdb指令的作用是：**让程序继续运行，直到当前所在的函数执行完毕并返回**. 指令简写是 `fin` 而不是 `f` （等价于 `frame` ，查看当前栈帧信息）.

