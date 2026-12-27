# 上机考试

## 考前情报汇总

10' + 5' bonus，考试时间 2026.12.26 10:00-~~12:00~~11:30.

前两题为：

* 进程调度算法：

    要会的是时间片轮转，ready 队列怎么维护，怎么从队列里选出下一个运行的进程. 某个时刻一个进程刚用完时间片，同时另一个进程进入 ready 队列，谁先入队要按实验里的规则写出来. 实验里这段队列代码是现成提供的，但机考仍然要求掌握.

* 物理地址与虚拟地址的翻译：

    在 RISC-V 上把虚拟地址翻译成物理地址：Sv 39 三级页表怎么一级级走下去，每一级页表项怎么用. 页表每一位表示什么、相关宏定义等题目里会给，不需要记住. ws 说上机题考的是课程内容里的内存和存储，较为简单，便于验证.

~~Bonus 为 同步机制中的 Semaphore，在实验中并未出现.~~**（2026.12.22通知：内存地址翻译的题目会作为Bonus，非Bonus部分是调度算法题（含2个小题））**

预设环境说明：

* 每道的代码量不大（约10-20行），是写一个不长的函数或例程. 比较可能的做法是前面的代码、结构、实验里的宏和页表每一位的含义都在题目里给好，只补其中一小块逻辑.
* 评分靠测试用例，用例过了就得分。出题者认为需要做的准备是把自己做过的实验再看懂，只要手写过、知道队列和页表怎么走，就足以面对整场考试.

## 参考资料

* [sld班实验文档](https://os.pages.zjusct.io/fa26/doc-shoulidan/)
* [ws班实验文档](https://yuque.zju.edu.cn/rm7fgb/oavh3g)
* [lh/lq/jjm班实验文档](https://os-26fall-bdd7c5.pages.zjusct.io/)
* [zzk班实验文档](https://os26-fall-f7df28.pages.zjusct.io/)

### Scheduler 相关问题

#### Round Robin (sld)

sld 实验文档的调度方法是 侵入式双向链表的Round Robin方法：

```c++
void schedule(void)
{
    /* TODO */
    struct list_head *head = &current->list;
    struct list_head *p;
    
    list_for_each(p, head) {
        if (p == &task_list) continue;
        struct task_struct *t = list_entry(p, struct task_struct, list);
        if (t->state == TASK_RUNNING) {
            t->se.runtime = TIME_SLICE;
            if (t != current)
                switch_to(t);
            return;
        }
    }
    if (current->state == TASK_RUNNING) // 这个 case 特别麻烦
        current->se.runtime = TIME_SLICE;
}
```

调度前回收死亡 thread:

```c
LIST_HEAD(task_list);

/* 模拟 release_task 里的摘链，不释放测试对象。 */
static unsigned release_calls;
void release_task(struct task_struct *task)
{
    ++release_calls;
    list_del(&task->list);
}

void reap_dead_tasks(void)
{
    /* TODO */
    struct list_head *p, *n;
    struct list_head *head = &current->list;
    list_for_each_safe(p, n, head) {
        struct task_struct *t = container_of(p, struct task_struct, list);
        if (t != current && t->state == TASK_DEAD) 
            release_task(t);
    }
}
```

```c
struct task_struct *copy_process(struct task_struct *old)
{
    if (old == NULL) old = current;
    struct task_struct *new_proc = &pool[used++];
    memcpy(new_proc, old, sizeof(*new_proc));
    new_proc->stack = stacks[used - 1];
    new_proc->pid = 100 + used;
    /* TODO */
    new_proc->state = TASK_RUNNING;
    new_proc->se.runtime = 0;
    new_proc->se.sum_exec_runtime = 0;
    INIT_LIST_HEAD(&new_proc->list);
    list_add_tail(&new_proc->list, &task_list); 
    // 这里不能写 list_add_tail(&new_proc->list, &current->list); 原因是 list_add_tail 是将新节点插入到第二个参数所指节点的前面，
    return new_proc;
}
```

> 如果打印了 pid = 2048，意味着访问了 `task_list` 这个哨兵节点. 可以用以下代码排除掉这个问题：
>
> ```c
> if (p == &task_list) continue;
>```
> 

含睡眠进程的轮转：

```c
void schedule(void)
{
    /* TODO */struct list_head *p, *n;
    struct task_struct *task;
    list_for_each_safe(p, n, &task_list){
        task = container_of(p, struct task_struct, list);
        if (task != current && task->state == TASK_DEAD)
            release_task(task);
    }
    list_for_each_safe(p, n, &current->list) {
        if (p == &task_list) continue;
        task = container_of(p, struct task_struct, list);
        if (task->state == TASK_RUNNING) {
            task->se.runtime = TIME_SLICE;
            switch_to(task);
            return;
        }
    }
    if (current->state == TASK_RUNNING)
        current->se.runtime = TIME_SLICE;
}
```

如果是按照其他班的文档描述，不用双向链表：

#### Round Robin (else)

```c
#define TIME_SLICE 3

void do_timer(void) {
    if (current != idle && current->counter > 0)
        --current->counter;
    if (current == idle || current->counter == 0)
        schedule();
}

void schedule(void) {
    uint64_t next_pid = current->pid + 1;
    if (next_pid >= NR_TASKS) next_pid = 1; // 这里pid不使用加1取模，因为pid不能为0
    struct task_struct* next = task[next_pid];
    next->counter = TIME_SLICE;
    if (next != current) switch_to(next);
}
```



#### SJF

```c
#define TEST_SCHED 1
#include <proc.h>

struct task_struct *idle;
struct task_struct *current;
struct task_struct *task[NR_TASKS];

/* 扩展输入。下标是 PID，counter 表示剩余 CPU 时间。 */
uint64_t arrival[NR_TASKS];
uint64_t now;

/* 测试程序在每个 tick 开始时调用 schedule，结束时负责扣减。 */
static unsigned switch_calls;
void switch_to(struct task_struct *next)
{
    ++switch_calls;
    current = next;
}

int next_task(void)
{
    int min_index = -1;
    for (int i = 1; i < NR_TASKS; i++) {
        if (task[i]->counter == 0 || arrival[i] > now)
            continue;
        if (min_index == -1 || task[i]->counter < task[min_index]->counter ||
            (task[i]->counter == task[min_index]->counter &&
             arrival[i] < arrival[min_index])) {
            min_index = i;
        }
    }
    return min_index;
}
void schedule(void){
    if (current != idle && current->counter > 0) return; // 无需调度
    int pid = next_task();
    struct task_struct *next = (pid == -1) ? idle : task[pid];
    if (next != current) switch_to(next);
}
```

这里**不需要**自己实现**全过程** `now` 的增加，只需要实现**某一时刻**的 `schedule()` 判断和操作.



#### FCFS

在前面的基础上把 `next_task` 函数写得更简单一点就行了.

```c
int next_task(void)
{
    int min_index = -1;
    for (int i = 0; i < NR_TASKS; i++) {
        if (task[i]->counter == 0 || arrival[i] > now)
            continue;
        if (min_index == -1 || arrival[i] < arrival[min_index]) {
            min_index = i;
        }
    }
    return min_index;
}
```



#### SRTF

```c
int next_task(void)
{
    int min_index = -1;
    uint64_t min_remain_time = 1000000;
    for (int i = 0; i < NR_TASKS; i++) {
        if (task[i]->counter == 0 || arrival[i] > now)
            continue;
        if (min_index == -1 || task[i]->counter < min_remain_time || arrival[i] < arrival[min_index] || task[i]->pid < task[min_index]->pid) {
            min_index = i;
            min_remain_time = task[i]->counter;
        }
    }
    return min_index;
}

void schedule(void)
{
    /* TODO: SRTF，比较剩余时间，必要时抢占。 */
    int pid = next_task();
    struct task_struct *next = (pid == -1) ? idle : task[pid];
    if (next != current) switch_to(next);
}
```

此时过不了case 2:

<img src="figures/exam/2.png" style="zoom: 33%;" />

这里要修改的是：

```c
for (int i = 0; i < NR_TASKS; i++) {
        if (task[i]->counter == 0 || arrival[i] > now)
            continue;
        if (min_index == -1 || task[i]->counter < min_remain_time || (task[i]->counter == min_remain_time && arrival[i] < arrival[min_index])) { // 仅在剩余时间相等时才比较到达时间
            min_index = i;
            min_remain_time = task[i]->counter;
        }
    }
```

即使这样修改完也过不完样例，还要改的是：

```c
	// 剩余时间相同，优先保持 current
    if (min_index != -1 && current != idle && current->counter == task[min_index]->counter)
        return current->pid;
```

综上：

```c
/* 测试程序在每个 tick 开始时调用 schedule，结束时负责扣减。 */
static unsigned switch_calls;
void switch_to(struct task_struct *next)
{
    ++switch_calls;
    current = next;
}

int next_task(void)
{
    int min_index = -1;
    uint64_t min_remain_time = 1000000;
    for (int i = 0; i < NR_TASKS; i++) {
        if (task[i]->counter == 0 || arrival[i] > now) continue;
        if (min_index == -1 || task[i]->counter < min_remain_time || (task[i]->counter == min_remain_time && arrival[i] < arrival[min_index])) {
            min_index = i;
            min_remain_time = task[i]->counter;
        }
    }
    // 剩余时间相同，优先保持 current
    if (min_index != -1 && current != idle && current->counter == task[min_index]->counter) return current->pid;
    
    return min_index;
}

void schedule(void)
{
    /* TODO: SRTF，比较剩余时间，必要时抢占。 */
    int pid = next_task();
    struct task_struct *next = (pid == -1) ? idle : task[pid];
    if (next != current) switch_to(next);
}
```



### 页表翻译

#### 直接翻译

<img src="figures/exam/1.png" style="zoom: 40%;" />

```c
uint64_t translate_4k(const uint64_t *pgtbl, uint64_t va)
{
    uint64_t vpn[3] = {VA2VPN0(va), VA2VPN1(va), VA2VPN2(va)};
    for (int i = 2; i >= 0; i--) {
        uint64_t pte = pgtbl[vpn[i]];
        uint64_t f_x = pte & PTE_X;
        uint64_t f_r = pte & PTE_R;
        uint64_t f_w = pte & PTE_W;
        uint64_t f_v = pte & PTE_V;
        if (!f_v || (!f_r && f_w)) return 0; // 无效页
        uint64_t leaf = (f_r | f_x) != 0; // 通过权限 bit 判断是否是 leaf
        uint64_t ppn = (pte & PTE_PPN) << 2; // 注意一定要 << 2 ！
        if (i == 0) {
            if (!leaf) return 0;
            return (va & 0xFFF) | ppn;
        }
        if (leaf) return 0;
        pgtbl = (const uint64_t *)(PA2VA(ppn)); 
    }
    return 0;
}
```

简直哄堂大笑了，这也不记得了：

**三种 const 指针的区别**

| 声明                       | 修改指针指向 | 修改指向的数据 |
| -------------------------- | ------------ | -------------- |
| `const uint64_t *p`        | ✅            | ❌              |
| `uint64_t * const p`       | ❌            | ✅              |
| `const uint64_t * const p` | ❌            | ❌              |

UVA2PA:

```c
static uint64_t UVA2PA(const void *va)
{
    if (!user_address((void *)va)) return 0; // 不是合适的 user_addr
    const pgd_t* table = current->pgd; // lab4 的根表指针是 current->pgd
    uint64_t vpn[3] = {VA2VPN(0, va), VA2VPN(1, va), VA2VPN(2, va)};
    for (int i = 2; i >= 0; i--) {
        uint64_t pte = table[vpn[i]];
        uint64_t f_r = pte & PTE_R;
        uint64_t f_x = pte & PTE_X;
        uint64_t f_w = pte & PTE_W;
        uint64_t f_v = pte & PTE_V;
        uint64_t f_u = pte & PTE_U;
        if (!f_v || (f_w && !f_r)) return 0;
        uint64_t leaf = (f_r | f_x) != 0;
        uint64_t pa = PTE2PA(pte);
        if (leaf) {
            uint64_t mask = ((uint64_t)PGSIZE << (9 * i)) - 1; // 作用是取出 offset
            if (!f_u || (pa & mask)) return 0; // 如果不是 user 或者 pa least bit 处于高位地址合不上，则错误.
            return pa | ((uint64_t)va & mask);
        }
        table = (const pgd_t*)PA2VA(pa);
    }
    return 0;
}
```

改变：不是在 level 0 才判定是否是合适的page，而是有三种页大小：4KB, 2MB, 1GB.

使用这个来合成最终的pa:

```c
	uint64_t mask = ((uint64_t)PGSIZE << (9 * i)) - 1;
	if (!f_u || (pa & mask)) return 0; // 如果不是 user 或者 pa least bit 处于高位地址合不上，则错误.
	return pa | ((uint64_t)va & mask);
```

#### 用户页拷贝

```c
pgd_t copy_leaf(pgd_t leaf, void *new_page)
{
    if (!(leaf & PTE_V)) return 0;
    memcpy(new_page, (const void*)PA2VA(PTE2PA(leaf)), PGSIZE);
    return (leaf & ~PTE_PPN) | PTE_PA2PPN(VA2PA(new_page));
}
```

首先是不需要循环拷贝，本身可以一次性 `memcpy(dst, src, size)`.

其次是深拷贝需要对 `new_page` 做改造：

> - 若 V 未置位，返回 0，不修改目标页；否则复制原页全部 `PGSIZE`（4096）字节，原页地址由 `PA2VA(PTE2PA(leaf))` 得到；
> - 返回新叶项：用 `PTE_PPN`（0x003FFFFFFFFFFC00）定位页号字段，只替换该字段，保留其他所有位；通过 `VA2PA(new_page)` 取得物理地址，由 `PTE_PA2PPN` 编码，不修改父页.

#### 打印页表

```c
static void vmprint_level(const uint64_t *pagetable, int level, uint64_t va_temp){
    for (int i = 0; i < 512; i++) {
        uint64_t pte = pagetable[i];
        if (!(pte & PTE_V)) continue;
        uint64_t va = va_temp | ((uint64_t)i << (12 + 9 * level));
        uint64_t pa = (pte & PTE_PPN) << 2;

        // Sv39 使用位 38 的值填充位 63～39
        if (va & (1ULL << 38)) va |= (~0ULL << 39);

        for (int j = 0; j < 3 - level; j++)
            printk(" ..");
        printk("%p: pte %p pa %p\n", (void *)va, (void *)pte, (void *)pa);
        
        // 非法的 W=1、R=0 项不继续遍历
        if ((pte & PTE_W) && !(pte & PTE_R))
            continue;
        int leaf = (pte & (PTE_R | PTE_X)) != 0;
        if (level > 0 && !leaf) {
            const uint64_t *next = (const uint64_t *)PA2VA(pa);
            vmprint_level(next, level - 1, va);
        }
    }
}

void vmprint(const uint64_t *pagetable)
{
    printk("page table %p\n", (void *)pagetable);
    vmprint_level(pagetable, 2, 0);
}
```



### *Semaphore相关问题

* Leetcode:

    | 题号     | 题目名称             | 链接                                                         |
    | :------- | :------------------- | :----------------------------------------------------------- |
    | 1114     | 按序打印             | [链接](https://leetcode.cn/problems/print-in-order/)         |
    | 1115     | 交替打印 FooBar      | [链接](https://leetcode.cn/problems/print-foobar-alternately/) |
    | 1116     | 打印零与奇偶数       | [链接](https://leetcode.cn/problems/print-zero-even-odd/)    |
    | 1117     | H2O 生成             | [链接](https://leetcode.cn/problems/building-h2o/)           |
    | 1195     | 多线程 Fizz Buzz     | [链接](https://leetcode.cn/problems/fizz-buzz-multithreaded/) |
    | 1226     | 哲学家进餐           | [链接](https://leetcode.cn/problems/the-dining-philosophers/) |
    | ~~1188~~ | ~~设计有限阻塞队列~~ | [链接](https://leetcode.cn/problems/design-bounded-blocking-queue/) |

* 实现 Semaphore：  [链接](https://www.lintcode.com/problem/3504/)

    ```c++
    #include <condition_variable>
    #include <mutex>
    
    class semaphore {
    public:
        semaphore(int cnt) : cnt(cnt) {}
    
        void acquire() {
            std::unique_lock<std::mutex> lock(mtx);
            cv.wait(lock, [this] { return this->cnt > 0; });
            cnt--;
        }
    
        void release() {
            std::unique_lock<std::mutex> lock(mtx);
            cnt++;
            cv.notify_all();
        }
    
        int cnt;
        std::mutex mtx;
        std::condition_variable cv;
    };
    ```

* 哲学家进餐问题：[C++ 多线程（七）：信号量 Semaphore 及 C++ 11 实现 - 自由技艺的文章 - 知乎](https://zhuanlan.zhihu.com/p/512969481)
