# Lab 6: FAT32 文件系统

[TOC] 

> [Lab 6: FAT32 文件系统 - ZJU OS](https://os.pages.zjusct.io/fa26/doc-shoulidan/lab6/)
>
> 本次实验中，我们将实现一个简单的 FAT32 文件系统驱动，使得内核能够读写文件系统镜像中的数据，并实现从文件系统中加载并运行用户态程序

## 环境配置

查看 `Makefile`:

<img src="figures/lab6/0.png" style="zoom: 45%;" />

解压 `disk.zip.img`：

```bash
unzip disk.zip.img
```

> VirtIO 块设备驱动的代码已经位于 `kernel/fs/virtio.c` 中，无需大家实现。你可以**直接使用其中提供的 `virtio_blk_read_sector()` 和 `virtio_blk_write_sector()` 函数来对磁盘扇区进行读写操作**.

NISH 让我想起来 MIT6.1810 这门课的 lab1/2，感觉代码架构和功能非常接近，也是搓一个简易的shell.



## Part 1: 设计文件抽象

### 笔记1

> 在 Unix 哲学中有着 **“Everything is a File”** 的设计思想，因此可用 OOP 来理解文件抽象这一思想……计算机系统中的一切事物，都可以**视为一串字节**，可以进行**读（read）、写（write）、寻址（lseek）**等基本操作.

抽象基类的创建：

```c
// kernel/include/fs.h
struct file {
    struct list_head list;
    int fd;     /* 文件描述符编号 */
    uint32_t opened;  /* 文件是否打开 */
    uint32_t perms;   /* 文件权限 */
    int64_t cfo;   /* 当前文件偏移 */

    /* 文件操作函数指针 */
    int64_t (*lseek)(struct file *file, int64_t offset, uint64_t whence);
    int64_t (*write)(struct file *file, const void *buf, uint64_t len);
    int64_t (*read)(struct file *file, void *buf, uint64_t len);

    char path[MAX_PATH_LENGTH]; /* 文件路径 */
};
```

鉴于本实验 OS 并不由 C++ 实现，因此不能使用继承的特性，而是必须：

- **使用函数指针和联合体（union）**分别放置具体实现的函数和数据
- **显式标注**子类型，相关代码需根据类型执行不同的操作

```c
struct file {
    uint32_t fs_type;  /* 文件系统类型 */
    union {
        struct fat32_file fat32_file;
    };
}
```

> 例如，创建 FAT32 文件系统的文件时，我们将 `fs_type` 设置为 `FS_TYPE_FAT32`，并将 `lseek()`、`write()` 和 `read()` 这几个函数指针指向 FAT32 文件系统的实现，比如 `fat32_write()` 等。相关代码需识别 `fs_type`，并使用 union 中的 `fat32_file` 成员来存取 FAT32 文件系统中的具体信息

把 `struct file` 绑定到进程结构体 `struct task_struct` 中，使得每个进程都可以通过该链表打开和管理多个文件：

```c
struct files_struct {
	struct list_head fd_list;
};

struct task_struct {
	/* ... */
	struct files_struct files; /**< 进程的文件描述符表 */
};
```

> **文件描述符（file descriptor）就是一个数字**，用于在进程的文件描述符表中寻找对应的文件对象。当前进程总是可以通过 `current->files` 访问自己的文件并进行文件操作。
>
> 有几个 FD 已经在习惯上被划定用于特定功能：
>
> - 标准输入 (`fd = 0`)
> - 标准输出 (`fd = 1`)
> - 标准错误输出 (`fd = 2`)

### Task 1: 实现标准输入输出

这个逻辑也挺绕的，按照 `fs.h` 里的结构体定义：

```c
struct file {
	struct list_head list;
	int fd; /* 文件描述符编号 */
	uint32_t opened; /* 文件是否打开 */
	uint32_t perms; /* 文件权限 */
	int64_t cfo; /* 当前文件偏移 */
	uint32_t fs_type; /* 文件系统类型 */

	union {
		struct fat32_file fat32_file;
	};
	...
	char path[MAX_PATH_LENGTH]; /* 文件路径 */
};

struct files_struct {
	struct list_head fd_list;
};

struct list_head {
	struct list_head *next; /**< 下一个节点 */
	struct list_head *prev; /**< 上一个节点 */
};
```

`list_entry()` 是好的，但是真的绕，如果考试没有 clangd 工具我都不知道怎么找能用的宏定义.

```c
/**
 * @brief 获取链表条目对应的结构体指针
 * @param ptr 链表头指针
 * @param type 结构体类型
 * @param member 链表头成员名
 * @return 结构体指针
 */
#define list_entry(ptr, type, member) container_of(ptr, type, member)
```

文件的创建是通过内存池来分配的：

```c
struct file* f = kmem_cache_alloc(file_cache);
memset(f, 0, sizeof(*f));
```

#### 管理生命周期

`find_fd_struct`:

```c
struct file *find_file_by_fd(struct files_struct *files, int fd)
{
	/* Bonus A */
	struct list_head* head = &(files->fd_list);
	struct list_head* p = head;
	list_for_each(p, head) {
		struct file *f = list_entry(p, struct file, list); // 还是对这个宏定义不算特别熟练
		int p_fd = f->fd;
		if (p_fd == fd) return f;
	}
	return NULL;
}
```



`alloc_fd_struct`：

```c
struct file *alloc_fd_struct(struct files_struct *files)
{
	/* Bonus A */
	struct file* f = kmem_cache_alloc(file_cache);
	memset(f, 0, sizeof(*f));

	int fd = 3; // 0/1/2特殊值保留
	while (find_file_by_fd(files, fd)) fd++;
	f->fd = fd;
	list_add_tail(&f->list, &files->fd_list); // 挂到文件列表的末尾.
	return f;
}
```



`copy_files`: 这个题目表达很糟糕，实际上是要复制全部的files，结果我以为是只复制一个.

```c
void copy_files(struct files_struct *new_files, struct files_struct *old_files)
{
	/* Bonus A */
	struct list_head *p;
	list_for_each(p, &old_files->fd_list) {
		struct file *old_file = list_entry(p, struct file, list);
		struct file *new_file = kmem_cache_alloc(file_cache);
		*new_file = *old_file; // 直接复制全部成员变量
		list_add_tail(&new_file->list, &new_files->fd_list); // 把new_file挂到链表尾部
	}
}
```



`free_file`, `free_files`: 这个定义就明显清晰一点了.

```c
void free_files(struct files_struct *files)
{
	/* Bonus A */
	struct list_head *p;
	list_for_each(p, &files->fd_list) {
		struct file *f = list_entry(p, struct file, list);
		list_del(p);
		kmem_cache_free(file_cache, f);
	}
}

int64_t free_file(struct files_struct *files, int fd)
{
	/* Bonus A */
	/**
	* @brief 关闭文件描述符，释放对应的文件结构体
	* @param files 进程的文件描述符表
	* @param fd 文件描述符
	* @return 0 成功，-1 失败
	*/
	struct file *p = find_file_by_fd(files, fd);
	if (!p) return -1;
	kmem_cache_free(file_cache, p);
	return 0;
}
```



#### 创建标准输入输出对象

这是我一开始写的，可以看出有点小问题：

```c
void file_init(struct files_struct *files)
{
	if (!file_cache) {
		file_cache = kmem_cache_create("file_struct_cache",
					       sizeof(struct file));
	}
	INIT_LIST_HEAD(&files->fd_list);

	// 初始化标准流：stdin (0), stdout (1), stderr (2)
	/* Bonus A */
	for (int fd = 0; fd < 3; fd++) {
		struct file *f = kmem_cache_alloc(file_cache);
		memset(f, 0, sizeof(*f));
		f->fd = fd;
		if (fd == 0) {
			f->perms = FILE_READABLE;
		} else {
			f->perms = FILE_WRITABLE;
		}
		list_add_tail(&f->list, &files->fd_list);
	}
}
```

首先是这部分我压根没看见的东西：

```c
struct file {
	...
    /* 文件操作函数指针 */
	int64_t (*lseek)(struct file *file, int64_t offset, uint64_t whence);
	int64_t (*write)(struct file *file, const void *buf, uint64_t len);
	int64_t (*read)(struct file *file, void *buf, uint64_t len);
	char path[MAX_PATH_LENGTH]; /* 文件路径 */
};
```

这三个指针的作用是让这三个标准流可用，能够读写回调.

需要改成：

```c
		f->fd = fd;
		f->opened = 1; // new
		if (fd == 0) {
			f->perms = FILE_READABLE;
             f->read = stdin_read; // new
		} else {
			f->perms = FILE_WRITABLE;
             f->write = (fd == 1) ? stdout_write : stderr_write; // new
		}
```

其中 `stdin_read` 这三个函数在 `vfs.c` 中定义了.

其次是 `opened` 这个奇怪的变量，它的作用是标识文件是否打开，意义目前不明.

#### 实现标准输入输出函数

> **阅读** `kernel/fs/vfs.c` 中的 `uart_getchar()` 和 `sbi_puts()` 函数，理解它们如何与 UART 设备交互完成字符的输入输出：
>
> ```c
> static char uart_getchar()
> {
> 	char ret;
> 	while (1) {
> 		struct sbiret sbi_result =
> 			sbi_debug_console_read(1, VA2PA((uint64_t)&ret), 0);
> 		... // 略
> 	}
> 	return ret;
> }
> 
> static void sbi_puts(const char *s)
> {
> 	... // 略
> 	sbi_debug_console_write(len, VA2PA((uint64_t)s), 0);
> }
> ```
> 
> 主要是调用了 `sbi_debug_console` 相关的读写函数来完成输入读取和输出.

`stdin_read` 写得很艰难，总之没有还手的力气了：

```c
int64_t stdin_read(struct file *file, void *buf, uint64_t len)
{
	/* Bonus A */
	// 叽里咕噜说什么呢，写不出来一点
	(void)file;
	if (len == 0) return 0;

	uint64_t addr = (uint64_t)buf;
	if (!buf || !user_address(buf) || len > VM_USER_STACK_TOP - addr)
		return -1; // 检验部分

	char *dst = buf;
	uint64_t saved_sum = csr_read(sstatus) & SSTATUS_SUM;

	for (uint64_t i = 0; i < len; i++) { // 这段应该很重要，但是看不明白
		char ch = uart_getchar();
		csr_set(sstatus, SSTATUS_SUM);
		dst[i] = ch;
		if (!saved_sum) csr_clear(sstatus, SSTATUS_SUM);
	}
	return len;
}
```

这里我不是很确定，是不是 `stdout_write` 和 `stderr_write` 可以使用同一套实现. 总之我写崩了，只能让 gpt 教我写.

```c
static int64_t std_write(const void *buf, uint64_t len)
{
	... // 检验部分略

	const char *src = buf;
	char chunk[128];
	uint64_t written = 0;

	// 用固定大小的内核缓冲区分批接收用户数据
	while (written < len) {
		size_t count = len - written;
		if (count > sizeof(chunk))
			count = sizeof(chunk);
		copy_from_user(chunk, src + written, count);

		// SBI 可能只写入部分数据，从当前块的剩余位置继续
		size_t offset = 0;
		while (offset < count) {
			size_t remaining = count - offset;
			struct sbiret result = sbi_debug_console_write(
				remaining, VA2PA((uint64_t)(chunk + offset)), 0);

			// 无法继续写入时，保留已经成功写出的字节数
			if (result.error || result.value <= 0 ||
			    (unsigned long)result.value > remaining)
				return written ? (int64_t)written : -1;

			offset += result.value;
			written += result.value;
		}
	}
	return written;
}

int64_t stdout_write(struct file *file, const void *buf, uint64_t len)
{
	/* Bonus A */
	(void)file;
	return std_write(buf, len);
}

int64_t stderr_write(struct file *file, const void *buf, uint64_t len)
{
	/* Bonus A */
	(void)file;
	return std_write(buf, len);
	// 跟 stdout_write 似乎没什么区别
}
```

接下来的是 `sys_read` 和 `sys_write` 功能：

```c
long sys_read(const struct pt_regs *regs)
{
	(void)regs;
	/* Bonus A */
	uint64_t fd = regs->a0;
	void* buf = (void*)regs->a1;
	uint64_t len = regs->a2;
	struct file *f = find_file_by_fd(&current->files, fd);
	if (!f || f->opened == 0) return -1; // 没有文件或者没打开
	if (f->perms != FILE_READABLE) return -1; // 权限错误
	if (f->read != stdin_read) return -1; // 指针不存在
	f->read(f, buf, len);
	return regs->a0;
}

long sys_write(const struct pt_regs *regs)
{
	(void)regs;
	/* Bonus A */
	uint64_t fd = regs->a0;
	void* buf = (void*)regs->a1;
	uint64_t len = regs->a2;
	struct file *f = find_file_by_fd(&current->files, fd);
	if (!f || f->opened == 0) return -1; // 没有文件或者没打开
	if (f->perms != FILE_WRITABLE) return -1; // 权限错误
	if (f->write != stdout_write || f->write != stderr_write) return -1; // 指针不存在
	f->write(f, buf, len);
	return regs->a0;
}
```

然而这是有许多问题的，经过 `make -C kernel -j$nproc` 和 `make run` 之后并没有显示出来 `hello, stdout!
hello, stderr!`：

<img src="figures/lab6/1.png" style="zoom: 45%;" />

这因为我犯了一个极其弱智的错误：

```c
if (f->write != stdout_write || f->write != stderr_write) return -1; // 指针不存在
```

上面这行再正常情况下直接 `return -1` 了，不会进行下一行的 `f->write(f, buf, len);`.

改成 `&&` 之后（实际上AI建议是直接删掉此行）：

<img src="figures/lab6/2.png" style="zoom: 45%;" />

此后正常进入 SHELL 了. 但是尝试输入时又出现了错误：

<img src="figures/lab6/3.png" style="zoom: 45%;" />

原因是没有返回正确的值，所以要做如下修改：

```c
...
f->write(f, buf, len);
return regs->a0;
// 改成以下：
return f->write(f, buf, len);
```

继续编译之后：

<img src="figures/lab6/4.png" style="zoom: 45%;" />

查找了一下，发现打印这个 `timer interrupt` 是由：

```c
// kernel/arch/riscv/kernel/trap.c
static void handle_timer_interrupt(void)
{
	clock_set_next_event();
	printk("timer interrupt\n"); // 这一行触发.
}
```

注释掉就干净了：

<img src="figures/lab6/5.png" style="zoom: 45%;" />

task 1 结束.

## Part 2: FAT32 文件系统

### 笔记2

> （看吐了）
>
> 我们在 `kernel/include/fat32.h` 提供了 `fat32_bpb` 和 `fat32_volume` 这两个数据结构的定义，其中：
>
> - `fat32_bpb`（FAT32 BIOS Parameter Block）是一个物理扇区，其中对应的是这个分区的元数据. 我们首先需要将该扇区的内容读到一个 `fat32_bpb` 数据结构中进行解析.
> - `fat32_volume` 需要根据 `fat32_bpb` 中的数据来进行计算并完成初始化，它存储了后续代码中我们需要用到的元数据.
>
> **以下内容对完成本次实验非常重要，请你仔细阅读：**
>
> - [FAT32文件系统？盘它！](https://www.youtube.com/watch?v=YfDU6g0CmZE&t=344s)里提到了“块”的概念，可以对标本次实验里的“扇区”（sector）
>     - `fat32_init` 函数里各种参数的计算方式可以参考本视频；
> - [Microsoft FAT Specification](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf) 是本次实验参考的标准，关于 `fat32_bpb`, `fat32_dir_entry` 等结构体各个字段的含义，可以直接参考本材料，例如：
>     - Page 7 讲解了 `fat32_bpb`，在 `fat32_init` 中会使用到；
>     - Page 23 处讲解了 `fat32_dir_entry`，在文件操作函数中会使用到
>
> FAT32 中的扇区以如下方式按顺序排列：
>
> - 第一个扇区即为 BPB，在这之后紧跟着的是一些保留扇区；
> - 接下来是第一个 FAT 表所在的扇区（这个表会占用多个扇区，需要从 BPB 中读取），和第二个 FAT 表所在的扇区（为第一个 FAT 表的备份）；
> - 再之后就是 FAT 数据区

大概是这样子的：

<img src="figures/lab6/6.jpg" style="zoom: 25%;" />

用 `fat32_init` 加以理解的话就是：

```c
/**
 * @brief 初始化 FAT32 文件系统
 * @param lba FAT32 分区起始扇区号
 * @param size FAT32 分区大小（单位：扇区数）
 */
void fat32_init(uint64_t lba, uint64_t size)
{
	virtio_blk_read_sector(lba, (void *)&fat32_header);
	/* Bonus A */
	fat32_volume.first_fat_sec = lba;
	fat32_volume.sec_per_cluster = fat32_header.sec_per_clus;
	fat32_volume.first_data_sec = lba + size * fat32_header.num_fats;
	fat32_volume.fat_sz = size;
}
```



### Task 2: 实现 FAT32 文件系统

这个任务也是云里雾里，增加了AI对代码的书写比重，因为实在是手搓不了.

`fat32_lseek`：

```c
/**
 * @brief 调整 FAT32 文件读写偏移
 * @param file 文件结构体指针
 * @param offset 偏移量
 * @param whence 偏移基准
 */
int64_t fat32_lseek(struct file *file, int64_t offset, uint64_t whence)
{
    // SEEK_SET 从文件开头算
	// SEEK_CUR 从当前偏移算
	// SEEK_END 从 FAT32 目录项记录的文件大小算
	if (whence == SEEK_SET) {
		file->cfo = offset /* Bonus A */;
	} else if (whence == SEEK_CUR) {
		file->cfo = file->cfo + offset /* Bonus A */;
	} else if (whence == SEEK_END) {
		struct fat32_dir *dir = &file->fat32_file.dir;
		uint64_t sec_offset = dir->index / FAT32_ENTRY_PER_SECTOR;
		if (dir->cluster < 2 || sec_offset >= fat32_volume.sec_per_cluster) return -1;
		// 目录项的索引以簇为单位，先定位扇区，再定位扇区内的条目
		struct fat32_dir_entry entries[FAT32_ENTRY_PER_SECTOR];
		uint64_t sector = cluster_to_sector(dir->cluster) + sec_offset;
		virtio_blk_read_sector(sector, entries);
		file->cfo = entries[dir->index % FAT32_ENTRY_PER_SECTOR].size + offset /* Bonus A */;
	} else {
		... // 略
	}
	return file->cfo;
}
```

后面的几个就更加力竭了，代码又臭又长读不懂也不想粘贴。总之，AI把我写的狗屎魔改成了人类不具备可读性的内容，宏定义与下划线齐飞，看完觉得吃了一发无量空处。

这里第一次编译运行完遇到一个问题：再次 `cat` 会提示 `command not found`.

<img src="figures/lab6/7.png" style="zoom: 50%;" />

这是因为 `edit` 本身有两个问题：`sys_lseek()` 直接返回 0，没有移动文件偏移；`sys_write()` 又拒绝了 FAT32 的写回调和 `O_RDWR` 的读写权限. edit 原来也没检查这些返回值，所以失败后会直接回到提示符. 修正这两处之后：

<img src="figures/lab6/8.png" style="zoom: 50%;" />

可以看到 `torvadls` 变成了大写的版本，嗯，应该算完成了.

## Part 3: 从文件系统加载用户态程序

emm，看不懂，大致思路应该是：

`fork → exec → exit → wait` 的调用链：

- 启动 nish：`start_kernel()` 调用 `user_mode_thread("/fat32/nish")`. 启动路径改用磁盘上的 ELF，原有的镜像打包规则保留；
- 执行 exec：加载器先从 FAT32 读取 ELF 头和程序头，建立新的 VMA. 验证通过后，才替换当前进程的页表和用户栈，重新初始化文件表和标准流，并将返回地址设为新程序入口. PID 和父子关系保留. 加载失败时返回 -1，原进程可以继续运行；
- 按需读盘：程序段缺页时，内核根据 VMA 记录的文件偏移从 FAT32 读取该页所需的数据。栈和程序段中超出文件内容的部分保持为零；
- 退出与回收：复用了现有的父子关系和 completion. 子进程先记录退出码，再唤醒父进程. `wait()` 读取退出码并回收子进程. 文件表释放改用安全遍历，避免释放节点后再访问它.

验证结果：

<img src="figures/lab6/9.png" style="zoom: 66%;" />

<img src="figures/lab6/10.png" style="zoom: 66%;" />

<img src="figures/lab6/11.png" style="zoom: 66%;" />

## 思考题

1. **FAT32 写入跨越扇区或簇边界时，如何定位下一段数据？**

    先用 `file->cfo` 定位. 用它除以每簇的字节数，商表示要从文件起始簇沿 FAT 链走几步，余数 `offset`是当前簇内的偏移.

    在当前簇里，再用除法和取余定位扇区：

    * 扇区号     = `cluster_to_sector(cluster) + offset / 512`
    * 扇区内偏移 = `offset % 512`
    * 本次写入量 = `min(剩余待写字节数, 512 - 扇区内偏移)`

    写完这一段后，用实际写入量推进 offset 和用户缓冲区的下标:

    * 只跨扇区时，下一轮用新的 offset 就能算出同一簇内的下一扇区;
    * 跨簇时，用 `next_cluster(cluster)` 查 FAT 表，并把簇内 offset 重置为 0. 下一簇在磁盘上可能不连续，所以这里要查 FAT 链.

    例如从扇区内第 510 字节写 4 字节，先写当前扇区最后 2 字节，再写下一扇区开头的 2 字节。如果当前扇区是簇的最后一个扇区，就先查下一簇. 部分扇区写入要先读原扇区，再覆盖这段字节并写回.

    

2. **ELF 首次取指缺页时，如何根据 VMA 算出读取的文件偏移和长度？哪些字节需要补零？**

    用缺页地址找到 VMA，再把缺页地址向下对齐得到 `page_va`. 要从磁盘读取的范围，是当前页和该 ELF 段有文件内容的部分的交集：

    ```c
    start = max(page_va, vm_start)
    end   = min(page_va + PGSIZE, vm_start + vm_filesz)
    ```

    * 文件偏移 = `vm_pgoff + (start - vm_start)`
    * 读取长度 = `end - start`
    * 页内位置 = `start - page_va`

    只有 `start < end` 时才读盘. `vm_pgoff` 是 ELF 段在文件中的起点，`start - vm_start` 是这次从段内跳过的字节数. 实现会先把整页清零，再把读到的字节填进页内对应位置. 因此，段起点之前的页内字节、段的文件内容结束后属于 BSS 的字节，以及本次没有文件数据可填的其余页内字节都保持为零. 如果这一页完全落在 BSS 中就整页清零.



## 验收 tips

1. **在镜像副本上执行 `edit /fat32/email 510 LAB6TEST`. 用 GDB 展示两次写入的扇区号和修改范围；重启后用 `cat` 确认内容仍在**

    ```bash
    cp disk.img /tmp/lab6-disk.img
    make debug FAT32_PATH=/tmp/lab6-disk.img
    ```

    另一个终端启动 `gdb`，这样可以直接看 sector、start 和 count.

    ```bash
    c
    ```

    在 qemu 的 `SHELL >` 输入 `edit /fat32/email 510 LAB6TEST`，gdb 第一次停下后执行（如果没有停下，就手动 `ctrl+C` 停掉并在 `virtio_blk_write_sector` 函数处打断点）：

    ```bash
    b virtio_blk_write_sector
    c
    # 回到 QEMU 再执行一次 edit /fat32/email 510 LAB6TEST，等 gdb 这边停下后：
    p sector
    up # 回到调用处
    p start
    p count
    ```

    <img src="figures/lab6/12.png" style="zoom: 50%;" />

    再执行一遍：

    ```bash
    c
    p sector
    up
    p start
    p count
    detach
    ```

    <img src="figures/lab6/13.png" style="zoom: 50%;" />

2. **执行 `run /fat32/print`，用 GDB 展示首次取指缺页的地址、对应 VMA、文件读取范围和新 PTE 的权限；确认子进程退出后 `nish` 恢复提示符**

    一个终端内：

    ```bash
    make debug FAT32_PATH=/tmp/lab6-disk.img
    ```

    另一个终端内启动 `make gdb`并按个 `c`. 等 QEMU 出现 `SHELL >`，输入 `run /fat32/print`. 如果 GDB 一直 Continuing，在 GDB 终端按 Ctrl+C，然后输入：

    ```bash
    del breakpoints
    tb sys_execve
    c
    ```

    GDB 停在 `sys_execve()` 后执行：

    ```bash
    tb do_page_fault if regs->scause == 12
    c
    p $scause
    p $sepc
    p $stval
    p *find_vma(&((struct task_struct *)$tp)->mm, $stval)
    ```

    看到 `scause = 12`，说明是指令缺页；`sepc = stval = 0x0`，说明首次取指的地址是 `0x0`. VMA 的 `vm_flags = 5` 表示可读、可执行，`vm_pgoff = 4096` 是该段在 ELF 文件内的起点.

    

## 总结

愿机考不要 crash，愿试题不要 page fault，瓦达西还没有记住 Sv39/用户态/fork机制 的全部细节，欧内该.

