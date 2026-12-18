#!/bin/bash
cat <<'EOF'
免责声明
本文和工具不是为了让“车友”在使用车机时，自己进行破解使用。然而，我认为每个人都应该有测试和备份自己车机程序的选择。本文原理和工具完全免费，仅供研究车机原理测试使用，任何个人和组织不得以任何形式进行出售，任何商业行为与我本人没有任何关系，并非我的本意。如果你车机有任何问题，请前往长城4S店处理。
本人不鼓励自行破解，对于不正确的使用，请自行承担责任。我不会同意以任何形式进行车机破解和不负责任的非法使用。当且仅当你拥有了软件的完整副本时，那么你可以将这些程序用于备份目的，且仅用于备份目的。最终用户许可协议(EULA)的影响如何，还有待观察，它不能取代法律，请务必牢记。此外，不对使用工具可能发生的损失或任何数据错误承担任何责任。
如果你使用本工具，则表示你自动同意上述书面协议，因此，有关 EULA 影响的任何责任和后果请自负。根据《计算机软件保护条例》的第十七条规定：为了学习和研究软件内含的设计思想和原理，通过安装、显示、传输或者存储软件等方式使用软件的，可以不经软件著作权人许可，不向其支付报酬。本文和工具作为原理研究、交流使用，完全免费，任何人不得用于商业用途，且下载后请务必于 24 小时内删除，如果是付费获得，那么你肯定被骗了！！！
计算机软件保护条例
https://www.gov.cn/gongbao/content/2013/content_2339471.htm
EOF
echo " "
echo "90APT开发 更新时间2026.12.15"
echo "只支持alma8、anolis8、opencloudos8、rockylinux8、oraclelinux8、centos8操作系统，不支持其他操作系统，建议使用国外服务器搭建"
echo "请先在云服务面板安全组放行 53UDP 80TCP 443TCP端口"
echo "在线监测您的服务器IP为"; 	curl ip.sb
echo "请输入服务器IP";read ipadd
echo "您输入的IP为 $ipadd"
echo "您要安装啥，1、安波福调试模式v5.1 2、德赛西威无线ADBv1.0"
echo "只输入数字:";read gongcheng
yum install bind nginx -y
firewall-cmd --add-port=53/udp --permanent
firewall-cmd --add-port=443/tcp --permanent
firewall-cmd --add-port=80/tcp --permanent
firewall-cmd --reload
curl http://gwm.90apt.com/linux/named.conf > /etc/named.conf
curl http://gwm.90apt.com/linux/named.rfc1912.zones > /etc/named.rfc1912.zones
curl http://gwm.90apt.com/linux/gwm.com.cn.zone > /var/named/gwm.com.cn.zone
sed -i "s/127.0.0.1/${ipadd}/g"  /var/named/gwm.com.cn.zone
systemctl start named;systemctl enable named
curl http://gwm.90apt.com/linux/key.pem > /etc/key.pem
curl http://gwm.90apt.com/linux/cert.pem > /etc/cert.pem
curl http://gwm.90apt.com/linux/nginx.conf > /etc/nginx/nginx.conf
curl http://gwm.90apt.com/linux/index.html > /usr/share/nginx/html/index.html
systemctl start nginx;systemctl enable nginx
if [[ $gongcheng -eq 1 ]];then
        curl http://gwm.90apt.com/linux/abf.apk.1 > /usr/share/nginx/html/3.0.apk
elif [[ $gongcheng -eq 2 ]];then
        curl http://gwm.90apt.com/linux/hy.apk.1 > /usr/share/nginx/html/3.0.apk
else
        curl http://gwm.90apt.com/linux/abf.apk.1 > /usr/share/nginx/html/3.0.apk
fi
echo "搭建完成，查看 gwm.90apt.com 教程，自行确认DNS搭建是否正常，简单测试: nslookup dzsms.gwm.com.cn IP地址"

