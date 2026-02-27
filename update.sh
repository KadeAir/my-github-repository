cat << 'EOF' > update.sh
#!/data/data/com.termux/files/usr/bin/bash

# 1. 安装必要的工具 (wget)
if ! command -v wget &> /dev/null; then
    echo "正在安装 wget..."
    pkg install wget -y
fi

# 2. 尝试从第一个地址下载
echo "正在从服务器1更新配置..."
wget -t 2 --no-hsts --no-check-certificate https://www.gitlabip.xyz/Alvin9999/PAC/refs/heads/master/backup/img/1/2/ipp/quick/1/config.yaml -O config.yaml

# 檢查文件大小，如果下載的是空文件或出錯則刪除
[ -s config.yaml ] || rm -f config.yaml

# 3. 如果失敗，嘗試從第二個地址下載
if [ ! -f config.yaml ]; then
    echo "服务器1连接失败，正在尝试服务器2..."
    wget -t 2 --no-hsts --no-check-certificate https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/1/config.yaml -O config.yaml
fi

# 4. 執行備份與替換邏輯
if [ -s config.yaml ]; then
    echo "下載成功，正在替換配置..."
    
    # 刪除舊備份
    rm -f ../config.yaml_backup
    
    # 備份當前配置
    if [ -f ../config.yaml ]; then
        mv ../config.yaml ../config.yaml_backup
    fi
    
    # 移動新配置到目標路徑
    cp config.yaml ../config.yaml
    rm config.yaml
    
    echo "------------------------------------"
    echo "已完成最新 Quick 配置更新！"
    echo "------------------------------------"
else
    echo "錯誤：所有服務器連接失敗，請檢查網絡或代理設置。"
fi
EOF

# 賦予權限並運行
chmod +x update.sh
./update.sh
