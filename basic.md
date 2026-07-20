# 0x01 shell

[Shell 脚本入门：从零开始写自动化脚本_shell脚本-CSDN博客](https://blog.csdn.net/wallwayj/article/details/147490896)



## echo

- -n：不输出换行符

- -e：启用转义字符

- -E：禁用转义字符

- ">"：输出内容并覆盖文件

- ">>"：追加内容到文件末尾

- 结合脚本进行输入输出：

  ````shell
  #!/bin/bash
  echo "Please enter your name:"
  read name
  echo "Hello, $name!"
  ````



## 定义变量

### 系统变量

- `PATH`：可执行





## 条件判断

条件判断符号：

- `-eq`：等于
- `-ne`：不等于
- `-gt`：大于
- `-lt`：小于
- `-ge`：大于等于
- `-le`：小于等于
- `-z`：字符串为空
- `-n`：字符串非空
- `-d`：判断文件夹是否存在
- `-f`：判断文件是否存在









# 0xff others 

## 代理

### proxychains

修改 `/etc/proxychains.conf` 

````c
[ProxyList]
# add proxy here ...
# meanwile
# defaults set to "tor"
#socks4    127.0.0.1 9050

# example
socks5  127.0.0.1 8888
````

