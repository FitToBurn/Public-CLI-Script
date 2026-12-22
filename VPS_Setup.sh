#!/bin/bash
green(){
    echo -e "\033[32m\033[01m$1\033[0m"
}
red(){
    echo -e "\033[31m\033[01m$1\033[0m"
}
yellow(){
    echo -e "\033[33m\033[01m$1\033[0m"
}
yteal(){
    echo -ne "\033[34m\033[01m$1\033[0m"
    echo -e "\033[36m\033[01m$2\033[0m"
}
enter_promote(){
    echo -ne "\033[34m\033[01m$1\033[0m"
}

is_apt_running() {
  ps aux | grep -E '[a]pt|[d]pkg' > /dev/null 2>&1
}

wait_for_apt() {
  while is_apt_running; do
    sleep 2
  done
}

firewall_settings(){
    ufw disable
    systemctl stop firewalld.service
    systemctl disable firewalld.service
    sudo iptables -F
    sudo iptables-save > /etc/iptables/rules.v4
}

cert(){
    
    apt-get update
    apt-get install -y curl jq

    update_cf_dns || exit 1
    
    real_addr=`ping ${domain} -c 1 | sed '1{s/[^(]*(//;s/).*//;q}'`
    local_addr=`curl ipv4.icanhazip.com`
    if [ "$mode" == "UC" ] || [ $real_addr == $local_addr ]; then
        green "==============================="
        green "Domain name resolves correctly."
        green "==============================="

        apt-get update
        wait_for_apt
        apt-get install -y unzip zip curl tar nginx
        #apt-get install -y libseccomp-devel
        systemctl enable nginx.service

        #设置伪装站
        rm -rf /var/www/html/*
        cd /var/www/html/
        wget https://github.com/atrandys/v2ray-ws-tls/raw/master/web.zip
            unzip web.zip
        systemctl restart nginx.service
        if [ "$mode" != "UC" ];then
            if test -s /usr/src/cert/fullchain.cer; then
                return 0
            fi
        fi
        mkdir /usr/src/cert
        rm -f /usr/src/cert/private.key
        rm -f /usr/src/cert/fullchain.cer
        curl https://get.acme.sh | sh
        ~/.acme.sh/acme.sh  --debug --set-default-ca --server letsencrypt
        ~/.acme.sh/acme.sh  --debug --force --issue  -d $domain  --webroot /var/www/html/
        ~/.acme.sh/acme.sh  --debug --installcert  -d  $domain   \
            --key-file   /usr/src/cert/private.key \
            --fullchain-file /usr/src/cert/fullchain.cer \
            --reloadcmd  "systemctl force-reload  nginx.service"

        if test -s /usr/src/cert/fullchain.cer; then
            return 0
        else
            red "=================================="
            red "Failed to install SSL Certificate."
            red "=================================="
            return 1
        fi
	
    else
        red "======================="
        red "Domain resolving error."
        red "======================="
        return 1
    fi
}

update_cf_dns(){

    local api="https://api.cloudflare.com/client/v4"
    local zone="$domain"
    local zone_id record_id old_ip ip result count data

    if [ "$ddns" == "NULL" ] || [ -z "$ddns" ]; then
        return 0
    fi

    if [ "$domain" == "NULL" ] || [ -z "$domain" ]; then
        red "Invalid domain."
        return 1
    fi

    cf_api(){
        printf 'Authorization: Bearer %s\n' "$ddns" |
        curl -fsS --max-time 20 \
            -H @- \
            -H "Content-Type: application/json" \
            "$@"
    }

    # 获取当前公网IPv4
    ip=$(curl -4fsS --max-time 10 https://api.ipify.org) || {
        red "Failed to obtain public IPv4."
        return 1
    }

    if [[ ! "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        red "Invalid IPv4 address."
        return 1
    fi

    # 自动获取Zone ID
    while [[ "$zone" == *.* ]]; do

        result=$(cf_api "$api/zones?name=$zone") || {
            red "Failed to retrieve Cloudflare Zone."
            return 1
        }

        zone_id=$(jq -r '.result[0].id // empty' <<< "$result")

        if [ -n "$zone_id" ]; then
            break
        fi

        zone=${zone#*.}

    done

    if [ -z "$zone_id" ]; then
        red "Cloudflare Zone not found."
        return 1
    fi

    # 查询现有DNS记录
    api="$api/zones/$zone_id/dns_records"

    result=$(cf_api "$api?type=A&name.exact=$domain") || {
        red "Failed to retrieve DNS records."
        return 1
    }

    count=$(jq -er 'select(.success) | .result | length' <<< "$result") || {
        red "Invalid DNS response."
        return 1
    }

    if [ "$count" -gt 1 ]; then
        red "Multiple A records found."
        return 1
    fi

    if [ "$count" -eq 0 ]; then

        # 创建DNS记录
        data=$(jq -n \
            --arg domain "$domain" \
            --arg ip "$ip" \
            '{
                type: "A",
                name: $domain,
                content: $ip,
                ttl: 1,
                proxied: false
            }')

        result=$(cf_api -X POST "$api" --data "$data") || {
            red "Failed to create DNS record."
            return 1
        }

    else

        # 获取记录ID和原IP
        record_id=$(jq -r '.result[0].id' <<< "$result")
        old_ip=$(jq -r '.result[0].content' <<< "$result")

        # IP相同则跳过
        if [ "$old_ip" == "$ip" ]; then
            green "DNS record already up to date."
            return 0
        fi

        # 更新DNS记录
        result=$(cf_api -X PATCH "$api/$record_id" \
            --data "{\"content\":\"$ip\"}") || {
            red "Failed to update DNS record."
            return 1
        }

    fi

    # 检查执行结果
    if jq -e '.success' <<< "$result" >/dev/null; then
        green "==============================="
        green "DNS record updated successfully."
        yteal " Domain: " "$domain"
        yteal " IPv4: " "$ip"
        green "==============================="
        yellow "Waiting 15 seconds for DNS propagation..."
        sleep 15
        return 0
    else
        red "Failed to update DNS record."
        return 1
    fi
}

install_docker(){

    curl -fsSL https://get.docker.com -o get-docker.sh
    sh get-docker.sh
    
    cat <<EOL >/etc/docker/daemon.json
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
EOL

    systemctl start docker
    systemctl enable docker
    systemctl enable containerd

    ###===Current List===###
    # Portainer
    # SubConverter
    # downloader
    # ddns
    # V2Fly
    if [ "$portainer" != "NULL" ];then
        install_portainer
    fi

    cat > /etc/nginx/nginx.conf << EOF
user nobody nogroup;
worker_processes auto;
error_log /var/log/nginx/error.log;
pid /run/nginx.pid;
include /usr/share/nginx/modules/*.conf;

events {
    worker_connections 1024;
}

http {
    log_format  main  '\$remote_addr - \$remote_user [\$time_local] "\$request" '
                      '\$status \$body_bytes_sent "\$http_referer" '
                      '"\$http_user_agent" "\$http_x_forwarded_for"';

    access_log  /var/log/nginx/access.log  main;

    sendfile            on;
    tcp_nopush          on;
    tcp_nodelay         on;
    keepalive_timeout   65;
    types_hash_max_size 2048;

    include             /etc/nginx/mime.types;
    default_type        application/octet-stream;
    include /etc/nginx/conf.d/*.conf;

    server {
        listen       80 default_server;
        listen       [::]:80 default_server;
        server_name  _;
        root         /var/www/html/;

        include /etc/nginx/default.d/*.conf;

        location / {
        }

        error_page 404 /404.html;
            location = /40x.html {
        }

        error_page 500 502 503 504 /50x.html;
            location = /50x.html {
        }
    }
EOF

    if [ "$mode" == "MS" ];then
    head -c -1 << EOF | cat >> /etc/nginx/nginx.conf
    server {
        listen $subconverter_port ssl http2;
        server_name  _;
        gzip on;
        ssl_certificate /usr/src/cert/fullchain.cer;
        ssl_certificate_key /usr/src/cert/private.key;

        location / {
            proxy_pass http://127.0.0.1:25500/;
            proxy_set_header  Host                \$http_host;
            proxy_set_header  X-Real-IP           \$remote_addr;
        }
    }    

    server {
        listen $downloader_port ssl http2;
        server_name  _;
        gzip on;
        ssl_certificate /usr/src/cert/fullchain.cer;
        ssl_certificate_key /usr/src/cert/private.key;

        location / {
            proxy_pass http://127.0.0.1:25501/;
            proxy_set_header  Host                \$http_host;
            proxy_set_header  X-Real-IP           \$remote_addr;
        }
    } 
EOF
    fi
    cat >> /etc/nginx/nginx.conf << EOF

}
EOF
    
    nginx -s reload
    
    if [ "$mode" == "MS" ];then

        # SubConverter
        docker pull tindy2013/subconverter:latest

        docker run -d \
        --name=subconverter \
        --restart=always \
        -p 25500:25500 \
        tindy2013/subconverter

        # downloader
        docker pull bigdaddywrangler/downloader
        docker volume create downloader
        generate_json "nodes"
        generate_json "keypair"
        generate_json "rules"
        generate_json "airport"
        mkdir -p 741 /usr/config/clash

        docker run -d \
        --name=downloader \
        --restart=always \
        -v /var/lib/docker/volumes/downloader/nodes.json:/usr/bin/nodes.json \
        -v /var/lib/docker/volumes/downloader/keypair.json:/usr/bin/keypair.json \
        -v /var/lib/docker/volumes/downloader/rules.json:/usr/bin/rules.json \
        -v /var/lib/docker/volumes/downloader/airport.json:/usr/bin/airport.json \
        -v /usr/config/clash:/usr/bin/clash \
        -p 25501:25501 \
        bigdaddywrangler/downloader:latest

    fi

    if [ "$ddns" != "NULL" ];then
    
        #ddns
        IFS='.' read -ra ADDR <<< "$domain"
        domain_length=${#ADDR[@]}
        zone=${ADDR[domain_length-2]}.${ADDR[domain_length-1]}
        unset ADDR[domain_length-1]
        unset ADDR[domain_length-2]
        subdomain=$(IFS=. ; echo "${ADDR[*]}")
        
        docker pull oznu/cloudflare-ddns
        docker run -d \
        --name=CloudflareDDNS \
        --restart=always \
        -e API_KEY=$ddns \
        -e ZONE=$zone \
        -e SUBDOMAIN=$subdomain \
        oznu/cloudflare-ddns

    fi
    proxy_update
}

install_portainer(){

    arr=(`echo $portainer | tr ';' ' '`)
    portainer_port=${arr[0]}
    portainer_passwd=${arr[1]}

    docker rm -f portainer
    docker volume rm portainer_data

    docker pull portainer/portainer-ce:latest
    docker volume create portainer_data
    mkdir -p 741 /usr/config/portainer
    echo -n $portainer_passwd > /usr/config/portainer/passwd

    docker run -d \
    -p $portainer_port:9443 -p 8000:8000 \
    --name=portainer \
    --restart=always \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v /var/lib/docker/volumes/portainer_data/:/data/ \
    -v /usr/src/cert:/cert \
    -v /usr/config/portainer/passwd:/tmp/portainer_password \
    portainer/portainer-ce --sslcert /cert/fullchain.cer --sslkey /cert/private.key --admin-password-file /tmp/portainer_password
}

proxy_update(){
    if [ "$v2fly" != "NULL" ];then
        #V2fly
        docker pull ghcr.io/v2fly/v2ray:latest
        docker volume create v2fly_config
        cat > /var/lib/docker/volumes/v2fly_config/config.json << EOF
{
    "log": {
        "access": {
        "type": "None"
        },
        "error": {
        "type": "Console",
        "level": "Warning"
        }
    },
    "inbounds": [
EOF

        IFS=';' read -ra rows <<< "$v2fly"

        for i in "${!rows[@]}"; do
            IFS=',' read -ra cols <<< "${rows[$i]}"

            protocol=${cols[0]}
            port=${cols[1]}
            password=${cols[2]}

            if [ "$i" -lt "$((${#rows[@]} - 1))" ]; then
                suffix=","
            else
                suffix=""
            fi
            
            if [ "$protocol" == "trojan" ]; then
                cat >> /var/lib/docker/volumes/v2fly_config/config.json << EOF
        {
            "listen": "0.0.0.0",
            "port": $port, 
            "protocol": "trojan",
            "settings": {
                "clients":[{"password": "$password"}]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{
                        "certificateFile": "/cert/fullchain.cer",
                        "keyFile": "/cert/private.key"
                    }]
                }
            }
        }$suffix
EOF

            elif [ "$protocol" == "ss" ]; then
                cat >> /var/lib/docker/volumes/v2fly_config/config.json << EOF
        {
            "listen": "0.0.0.0",
            "port": $port, 
            "protocol": "shadowsocks",
            "settings":{
                "method": "chacha20-ietf-poly1305",
                "password": "$password",
                "network": "tcp,udp"
            }
        }$suffix
EOF

            elif [ "$protocol" == "hy2" ]; then
                cat >> /var/lib/docker/volumes/v2fly_config/config.json << EOF
        {
            "listen": "0.0.0.0",
            "port": $port,
            "protocol": "hysteria2",
            "settings": {},
            "streamSettings": {
                "security": "tls",
                "securitySettings": {
                    "certificate": [
                        {
                            "certificate_file": "/cert/fullchain.cer",
                            "key_file": "/cert/private.key",
                            "usage": "ENCIPHERMENT"
                        }
                    ]
                },
                "transport": "hysteria2",
                "transportSettings": {
                    "password": "$password",
                    "use_udp_extension": true,
                    "congestion": {
                        "type": "bbr"
                    }
                }
            }
        }$suffix
EOF

            fi
        done

        cat >> /var/lib/docker/volumes/v2fly_config/config.json << EOF
  ],
  "outbounds": [{ 
    "protocol": "freedom"
  }]
}
EOF

        docker run -d \
        --network=host \
        --name=v2fly \
        --restart=always \
        -v /var/lib/docker/volumes/v2fly_config/config.json:/etc/v2ray/config.json \
        -v /usr/src/cert:/cert \
        ghcr.io/v2fly/v2ray:latest \
        run -c /etc/v2ray/config.json -format jsonv5
    fi
}

ssh_update(){

    useradd -m ${admin_username}
    chpasswd <<< "${admin_username}:${admin_passwd}"

    chmod 777 /etc/sudoers
    cat > /etc/sudoers << EOF
Defaults   !visiblepw
Defaults    always_set_home
Defaults    match_group_by_gid
Defaults    always_query_group_plugin
Defaults    env_reset
Defaults    env_keep =  "COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS"
Defaults    env_keep += "MAIL PS1 PS2 QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE"
Defaults    env_keep += "LC_COLLATE LC_IDENTIFICATION LC_MEASUREMENT LC_MESSAGES"
Defaults    env_keep += "LC_MONETARY LC_NAME LC_NUMERIC LC_PAPER LC_TELEPHONE"
Defaults    env_keep += "LC_TIME LC_ALL LANGUAGE LINGUAS _XKB_CHARSET XAUTHORITY"
Defaults    secure_path = /sbin:/bin:/usr/sbin:/usr/bin
root	ALL=(ALL) 	ALL
${admin_username} ALL=(ALL) NOPASSWD: ALL
%wheel	ALL=(ALL)	ALL
EOF
    chmod 440 /etc/sudoers
    cat > /etc/ssh/sshd_config << EOF
Port ${ssh_port}
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
SyslogFacility AUTHPRIV
PermitRootLogin no
AuthorizedKeysFile	.ssh/authorized_keys
PasswordAuthentication yes
ChallengeResponseAuthentication no
GSSAPIAuthentication yes
GSSAPICleanupCredentials no
UsePAM yes
X11Forwarding yes
PrintMotd no
ClientAliveInterval 420
AcceptEnv LANG LC_CTYPE LC_NUMERIC LC_TIME LC_COLLATE LC_MONETARY LC_MESSAGES
AcceptEnv LC_PAPER LC_NAME LC_ADDRESS LC_TELEPHONE LC_MEASUREMENT
AcceptEnv LC_IDENTIFICATION LC_ALL LANGUAGE
AcceptEnv XMODIFIERS
Subsystem	sftp	sudo -n true && sudo -n /usr/lib/openssh/sftp-server || /usr/lib/openssh/sftp-server
EOF
    echo y | apt install policycoreutils-python-utils
    semanage port -a -t ssh_port_t -p tcp ${ssh_port}
    semanage port -l | grep ssh

    cat >> /home/${admin_username}/.profile << EOF
    
    
if [ \$(id -u) -ne 0 ]; then
  sudo -i
fi
EOF

    systemctl restart sshd
    usermod -a -G docker ${admin_username}
  
}

generate_json(){

    if [ "$1" == "nodes" ];then
        arr=(`echo $nodes | tr ';' ' '`)
        cat > /var/lib/docker/volumes/downloader/nodes.json << EOF
    {
        "nodes":[
EOF
    
    for ((i=0;i<${#arr[@]};i++))
    do
        arrtemp=(`echo ${arr[$i]} | tr ',' ' '`)
        head -c -1 << EOF | cat >> /var/lib/docker/volumes/downloader/nodes.json
            {
                "name":"${arrtemp[2]}",
                "protocol":"${arrtemp[0]}",
                "server":"${arrtemp[1]}"
            }
EOF
        if [ "$i" != "$((${#arr[@]}-1))" ];then
            echo "," | cat >> /var/lib/docker/volumes/downloader/nodes.json
        fi
    done
    
    cat >> /var/lib/docker/volumes/downloader/nodes.json << EOF
    
        ]
    }
EOF

    elif [ "$1" == "rules" ];then
        arr=(`echo $rules | tr ';' ' '`)
        cat > /var/lib/docker/volumes/downloader/rules.json << EOF
    {
        "rules":[
EOF
    
    for ((i=0;i<${#arr[@]};i++))
    do
        head -c -1 << EOF | cat >> /var/lib/docker/volumes/downloader/rules.json
            "${arr[$i]}"
EOF
        if [ "$i" != "$((${#arr[@]}-1))" ];then
            echo "," | cat >> /var/lib/docker/volumes/downloader/rules.json
        fi
    done
    
    cat >> /var/lib/docker/volumes/downloader/rules.json << EOF
    
        ]
    }
EOF

    elif [ "$1" == "keypair" ];then
        arr=(`echo $keypair | tr ';' ' '`)
        cat > /var/lib/docker/volumes/downloader/keypair.json << EOF
    {
        "keys":["${arr[0]}","${arr[1]}","${arr[2]}"]
    }
EOF

    elif [ "$1" == "airport" ];then
        arr=(`echo $airport | tr ';' ' '`)
        cat > /var/lib/docker/volumes/downloader/airport.json << EOF
    {
        "airport":["${arr[0]}","${arr[1]}"]
    }
EOF

    fi

}

#=============================================================================
#=============================================================================
#=============================================================================
#=============================================================================
#===========================Beginning of the script===========================
#=============================================================================
#=============================================================================
#=============================================================================
#=============================================================================

[[ $EUID -ne 0 ]] && red "[Error] This script must be run as root!" && exit 1

domain="NULL"
mode="NULL"

zone="NULL"
subdomain="NULL"

nodes="NULL"
keypair="NULL"
rules="NULL"
airport="NULL"

ssh="NULL"
ssh_port="NULL"
admin_username="NULL"
admin_passwd="NULL"

v2fly="NULL"

ports="NULL"
subconverter_port="NULL"
downloader_port="NULL"

portainer="NULL"
portainer_port="NULL"
portainer_passwd="NULL"

ddns="NULL"

if [ $# -ne 0 ];then
    TEMP=`getopt -o "" -l mode:,domain:,ssh:,ports:,v2fly:,portainer:,nodes:,keypair:,rules:,airport:,ddns:, -- "$@"`
    eval set -- $TEMP
    while true ; do
            case "$1" in
                    --mode) 
                        mode=$2;
                        shift 2;;
                    --domain) 
                        domain=$2;
                        shift 2;;
                    --ssh) 
                        ssh=$2;
                        shift 2;;
                    --ports) 
                        ports=$2;
                        shift 2;;
                    --v2fly) 
                        v2fly=$2;
                        shift 2;;
                    --portainer) 
                        portainer=$2;
                        shift 2;;
                    --nodes) 
                        nodes=$2;
                        shift 2;;
                    --keypair) 
                        keypair=$2;
                        shift 2;;
                    --rules) 
                        rules=$2;
                        shift 2;;
                    --airport) 
                        airport=$2;
                        shift 2;;
                    --ddns) 
                        ddns=$2;
                        shift 2;;
                    --) 
                        shift ; 
                        break ;;
                    *) 
                        red "Invalid option.";
                        exit 1;;
            esac
    done
fi

clear

# ServerInitialization
if [ "$mode" == "MS" ] || [ "$mode" == "NS" ];then

    if [ "$mode" == "MS" ];then
        if [ "$ssh" == "NULL" ] || [ "$domain" == "NULL" ] || [ "$ports" == "NULL" ] || [ "$airport" == "NULL" ] || [ "$nodes" == "NULL" ] || [ "$keypair" == "NULL" ] || [ "$rules" == "NULL" ] || [ "$airport" == "NULL" ];then
            red "Invalid option.";
            exit 1
        fi
    fi
    if [ "$mode" == "NS" ];then
        if [ "$ssh" == "NULL" ] || [ "$domain" == "NULL" ];then
            red "Invalid option.";
            exit 1
        fi
    fi
    
    arr=(`echo $ssh | tr ';' ' '`)
    ssh_port=${arr[0]}
    admin_username=${arr[1]}
    admin_passwd=${arr[2]}

    arr=(`echo $portainer | tr ';' ' '`)
    portainer_port=${arr[0]}
    portainer_passwd=${arr[1]}

    arr=(`echo $ports | tr ';' ' '`)
    subconverter_port=${arr[0]}
    downloader_port=${arr[1]}

    green "============================================================"
    if [ "$mode" == "MS" ];then
        yellow " Main Server Configuration:"
    fi
    if [ "$mode" == "NS" ];then
        yellow " Node Server Configuration:"
    fi
    yteal " VPS Domain:" $domain
    yteal " VPS IPv4:" $(curl -s ipv4.icanhazip.com)
    green "============================================================"
    echo
    enter_promote " Confirm(y/n):"
    read confirmation
    if [ "$confirmation" == "y" ] || [ "$confirmation" == "Y" ];then
        echo
        firewall_settings
        cert
        if [ "$?" != "1" ];then
            install_docker
            ssh_update
            clear
            green "============================================================"
            if [ "$mode" == "MS" ];then
                yellow " Main Server Installation Complete."
            fi
            if [ "$mode" == "NS" ];then
                yellow " Node Server Installation Complete."
            fi
            yteal " VPS Domain:" $domain
            yteal " VPS IPv4:" $(curl -s ipv4.icanhazip.com)
            green "============================================================"
        else
            exit 0
        fi
    else
        red " Exit"
        echo
        exit 0
    fi

# UpdateCert
elif [ "$mode" == "UC" ];then
    if [ "$domain" == "NULL" ];then
        red "Invalid option.";
        exit 1
    fi

    container_name="CloudflareDDNS"
    if [ "$(docker ps -a -q -f name=$container_name)" ]; then

        IFS='.' read -ra ADDR <<< "$domain"
        domain_length=${#ADDR[@]}
        zone=${ADDR[domain_length-2]}.${ADDR[domain_length-1]}
        unset ADDR[domain_length-1]
        unset ADDR[domain_length-2]
        subdomain=$(IFS=. ; echo "${ADDR[*]}")
    
        ddns=$(docker exec $container_name env | grep API_KEY | cut -d'=' -f2)
        docker stop $container_name && docker rm $container_name

        docker pull oznu/cloudflare-ddns
        docker run -d \
        --name=$container_name \
        --restart=always \
        -e API_KEY=$ddns \
        -e ZONE=$zone \
        -e SUBDOMAIN=$subdomain \
        oznu/cloudflare-ddns

    fi
    sleep 10

    cert
    if [ "$?" != "1" ];then
        systemctl restart docker
        green "=================================================="
        yteal " " "SSL Certificate has been successfully Updated."
        green "=================================================="
    else
        exit 0
    fi

# #UpdateSub
elif [ "$mode" == "US" ];then
    if [ "$nodes" == "NULL" ] && [ "$keypair" == "NULL" ] && [ "$rules" == "NULL" ] && [ "$airport" == "NULL" ];then
        red "Invalid option.";
        exit 1
    fi
    if [ "$nodes" != "NULL" ];then
        generate_json "nodes"
    fi
    if [ "$keypair" != "NULL" ];then
        generate_json "keypair"
    fi
    if [ "$rules" != "NULL" ];then
        generate_json "rules"
    fi
    if [ "$airport" != "NULL" ];then
        generate_json "airport"
    fi
    docker restart downloader
    green "==================================================="
    yteal " " "Subscription info has been successfully Updated."
    green "==================================================="
    exit 0

# #Update v2fly Proxy Image 
elif [ "$mode" == "UPIMAGE" ];then
    docker stop v2fly
    docker rm v2fly
    docker pull ghcr.io/v2fly/v2ray:latest
    docker run -d \
    --network=host \
    --name=v2fly \
    --restart=always \
    -v /var/lib/docker/volumes/v2fly_config/config.json:/etc/v2ray/config.json \
    -v /usr/src/cert:/cert \
    ghcr.io/v2fly/v2ray:latest \
    run -c /etc/v2ray/config.json -format jsonv5
    green "==================================================="
    yteal " " "V2FLY has been successfully Updated."
    green "==================================================="
    exit 0

# #Update v2fly Proxy Image 
elif [ "$mode" == "UPROXY" ];then
    if [ "$v2fly" == "NULL" ];then
        red "Invalid option.";
        exit 1
    fi
    docker stop v2fly
    docker rm v2fly
    proxy_update
    green "==================================================="
    yteal " " "V2FLY has been successfully Updated."
    green "==================================================="
    exit 0

# #Update Admin Account
elif [ "$mode" == "UA" ];then
    if [ "$ssh" == "NULL" ];then
        red "Invalid option.";
        exit 1
    fi
    arr=(`echo $ssh | tr ';' ' '`)
    ssh_port=${arr[0]}
    admin_username=${arr[1]}
    admin_passwd=${arr[2]}
    ssh_update
    green "==================================================="
    yteal " " "Admin info has been successfully Updated."
    green "==================================================="
    exit 0

# #Install Portainer
elif [ "$mode" == "PTER" ];then
    if [ "$portainer" == "NULL" ];then
        red "Invalid option.";
        exit 1
    fi
    install_portainer
    green "==================================================="
    yteal " " "Portainer has been successfully Installed."
    green "==================================================="
    exit 0
fi
