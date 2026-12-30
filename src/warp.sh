is_warp_wgcf_repo=ViRb3/wgcf
is_warp_wgcf_bin=$is_core_dir/bin/wgcf
is_warp_def_public_key=bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
is_warp_def_endpoint=engage.cloudflareclient.com:2408
is_warp_list=(
    "一键配置 WARP"
    "导入 wgcf 配置文件"
    "设置密钥"
    "添加域名"
    "删除域名"
    "查看状态"
    "关闭 WARP"
)

warp_set() {
    if [[ $(echo -e "1.11.0\n$is_core_ver" | sort -V | head -n1) != '1.11.0' ]]; then
        err "当前 $is_core_name 版本 ($is_core_ver) 不支持 WARP 分流, 请先升级到 1.11.0 或更高版本."
    fi
    [[ ! -f $is_config_json ]] && err "无法找到配置文件: $is_config_json"
    is_warp_do=${1,,}
    if [[ ! $is_warp_do ]]; then
        is_tmp_list=("${is_warp_list[@]}")
        ask list is_warp_pick null "\n请选择 WARP 操作:\n"
        is_warp_do=$(echo auto import key add del list off | cut -d ' ' -f $REPLY)
    fi
    case $is_warp_do in
    auto)
        warp_auto "${@:2}"
        ;;
    wgcf)
        warp_wgcf
        ;;
    import)
        warp_import "$2"
        ;;
    key)
        warp_key "${@:2}"
        ;;
    add | del)
        warp_domain $is_warp_do "${@:2}"
        ;;
    list | status | s)
        warp_status
        ;;
    off)
        warp_save off
        msg "\n已关闭 WARP 分流.\n"
        ;;
    *)
        err "无法识别 ($1), 请使用: $is_core warp [auto | wgcf | import | key | add | del | list | off]"
        ;;
    esac
}

# one-key setup: download wgcf, register, generate, import, optional domains
warp_auto() {
    is_warp_auto=1
    [[ ! -x $is_warp_wgcf_bin ]] && warp_wgcf
    is_warp_profile=$is_core_dir/wgcf-profile.conf
    if [[ -f $is_warp_profile ]]; then
        msg "\n检测到已有配置: $is_warp_profile, 直接导入 (如需重新注册请先删除 $is_core_dir/wgcf-*)"
    else
        (
            cd "$is_core_dir" || exit 1
            if [[ ! -f wgcf-account.toml ]]; then
                msg "\n正在注册 WARP 账号..."
                "$is_warp_wgcf_bin" register --accept-tos || exit 1
                [[ -f wgcf-account.toml ]] && chmod 600 wgcf-account.toml
            fi
            msg "\n正在生成 WARP 配置..."
            "$is_warp_wgcf_bin" generate || exit 1
            [[ -f wgcf-profile.conf ]] && chmod 600 wgcf-profile.conf
        ) || err "WARP 注册或生成配置失败, 请稍后重试, 或使用 $is_core warp key 手动设置密钥."
    fi
    [[ ! -f $is_warp_profile ]] && err "未找到生成的配置文件: $is_warp_profile"
    if [[ $# -gt 0 ]]; then
        is_warp_auto_domains=$(sed 's/，/ /g; s/,/ /g' <<<"$*")
        if [[ ${is_warp_auto_domains//[[:space:]]/} ]]; then
            is_warp_no_restart=1
            warp_import "$is_warp_profile"
            is_warp_no_restart=
            warp_domain add "$is_warp_auto_domains"
        else
            warp_import "$is_warp_profile"
            warp_status
        fi
    else
        warp_import "$is_warp_profile"
        echo -ne "请输入要走 WARP 的域名 (多个用空格或逗号分隔, 直接回车跳过): "
        read -r is_warp_domains
        is_warp_auto_domains=$(sed 's/，/ /g; s/,/ /g' <<<"$is_warp_domains")
        if [[ ${is_warp_auto_domains//[[:space:]]/} ]]; then
            warp_domain add "$is_warp_auto_domains"
        else
            warp_status
        fi
    fi
}

# install wgcf
warp_wgcf() {
    mkdir -p "$is_core_dir/bin"
    is_wgcf_ver=$(_wget -qO- "https://api.github.com/repos/$is_warp_wgcf_repo/releases/latest?v=$RANDOM" | grep tag_name | grep -E -o 'v([0-9.]+)')
    [[ ! $is_wgcf_ver ]] && err "获取 wgcf 最新版本失败."
    is_wgcf_tmp=$is_warp_wgcf_bin.tmp
    if ! _wget -t 5 -c "https://github.com/$is_warp_wgcf_repo/releases/download/$is_wgcf_ver/wgcf_${is_wgcf_ver:1}_linux_$is_arch" -O $is_wgcf_tmp; then
        rm -f $is_wgcf_tmp
        err "下载 wgcf 失败."
    fi
    mv -f $is_wgcf_tmp $is_warp_wgcf_bin
    chmod +x $is_warp_wgcf_bin
    _green "\n已安装 wgcf $is_wgcf_ver: $is_warp_wgcf_bin\n"
    [[ ! $is_warp_auto ]] && {
        msg "请自行注册并生成配置, 或直接运行 $(_green "$is_core warp auto"):"
        msg "  $(_green "cd $is_core_dir")"
        msg "  $(_green "$is_warp_wgcf_bin register --accept-tos")"
        msg "  $(_green "$is_warp_wgcf_bin generate")"
        msg "然后导入: $(_green "$is_core warp import $is_core_dir/wgcf-profile.conf")\n"
    }
}

# import wgcf-profile.conf
warp_import() {
    is_warp_file=$1
    [[ ! $is_warp_file ]] && ask string is_warp_file "请输入 wgcf 配置文件路径 (例如 $is_core_dir/wgcf-profile.conf):"
    [[ ! -f "$is_warp_file" ]] && err "无法找到文件: $is_warp_file"
    is_warp_private_key=$(tr -d '\r' <"$is_warp_file" | sed -nE 's/^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' | head -n1)
    is_warp_addr=$(tr -d '\r' <"$is_warp_file" | sed -nE 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*([^#]*).*/\1/p' | tr '\n' ',')
    is_warp_public_key=$(tr -d '\r' <"$is_warp_file" | sed -nE 's/^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' | head -n1)
    is_warp_endpoint=$(tr -d '\r' <"$is_warp_file" | sed -nE 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' | head -n1)
    [[ ! $is_warp_private_key || ! $is_warp_addr ]] && err "无法从 ($is_warp_file) 读取 PrivateKey 或 Address."
    warp_save
    msg "\n已导入 WARP 配置: $(_green $is_warp_file)\n"
}

# set key by hand; [private_key] [address,...] [public_key] [endpoint]
warp_key() {
    is_warp_private_key=$1
    is_warp_addr=$2
    is_warp_public_key=$3
    is_warp_endpoint=$4
    [[ ! $is_warp_private_key ]] && ask string is_warp_private_key "请输入 WARP 私钥 (PrivateKey):"
    [[ ! $is_warp_addr ]] && {
        echo -ne "请输入 WARP 地址 (Address, 多个用逗号分隔, 例如 172.16.0.2/32,2606:4700:110:8a36::1/128):"
        read -r is_warp_addr
        [[ ! $is_warp_addr ]] && err "未输入 WARP 地址."
    }
    [[ ! $is_warp_public_key ]] && {
        is_default_arg=$is_warp_def_public_key
        ask string is_warp_public_key "请输入对端公钥 (PublicKey) (默认 $(_green $is_default_arg)):"
    }
    [[ ! $is_warp_endpoint ]] && {
        is_default_arg=$is_warp_def_endpoint
        ask string is_warp_endpoint "请输入 Endpoint (默认 $(_green $is_default_arg)):"
    }
    warp_save
    msg "\n已设置 WARP 密钥.\n"
}

# add or del domains
warp_domain() {
    is_warp_domains=$(sed 's/，/ /g; s/,/ /g' <<<"${*:2}")
    [[ ! $is_warp_domains ]] && {
        echo -ne "请输入域名 (多个用空格或逗号分隔, 例如 example.com):"
        read -r is_warp_domains
        is_warp_domains=$(sed 's/，/ /g; s/,/ /g' <<<"$is_warp_domains")
        [[ ! $is_warp_domains ]] && err "未输入域名."
    }
    # remove scheme, path, query, port, leading *. or . and trailing .
    read -ra is_warp_arr <<<"$is_warp_domains"
    is_warp_domains=$(for v in "${is_warp_arr[@]}"; do sed -E 's#^.*://##;s#[/?].*##;s#:[0-9]+$##;s#^\*?\.##;s#\.$##' <<<"${v,,}"; done | jq -R -c -s 'split("\n")|map(select(.!=""))')
    [[ $is_warp_domains == '[]' ]] && err "未输入有效的域名."
    if [[ $1 == 'add' ]]; then
        [[ ! $(jq '.endpoints[]?|select(.tag=="warp")|.tag' $is_config_json) ]] && err "请先设置 WARP 密钥: $is_core warp auto 或 $is_core warp key"
        is_warp_list_json=$(jq -c --argjson d "$is_warp_domains" '[.route.rules[]?|select(.outbound=="warp")|.domain_suffix[]?] + $d|unique' $is_config_json)
    else
        is_warp_list_json=$(jq -c --argjson d "$is_warp_domains" '[.route.rules[]?|select(.outbound=="warp")|.domain_suffix[]?] - $d' $is_config_json)
    fi
    warp_save rules
    warp_status
}

# save config.json; $1: (empty) endpoint, rules, off
warp_save() {
    case $1 in
    off)
        is_warp_new_json=$(jq '
            (.endpoints // [] | map(select(.tag != "warp"))) as $e
            | (.route.rules // [] | map(select(. != {action:"sniff"} and .outbound != "warp"))) as $r
            | if ($e|length) > 0 then .endpoints = $e else del(.endpoints) end
            | if ($r|length) > 0 then .route.rules = $r else del(.route.rules) end
            | if .route == {} then del(.route) else . end' $is_config_json)
        ;;
    rules)
        is_warp_new_json=$(jq --argjson d "$is_warp_list_json" '
            (.route.rules // [] | map(select(. != {action:"sniff"} and .outbound != "warp"))) as $r
            | ((if ($d|length) > 0 then [{action:"sniff"},{domain_suffix:$d,outbound:"warp"}] else [] end) + $r) as $r
            | if ($r|length) > 0 then .route.rules = $r else del(.route.rules) end
            | if .route == {} then del(.route) else . end' $is_config_json)
        ;;
    *)
        [[ ! $is_warp_public_key ]] && is_warp_public_key=$is_warp_def_public_key
        [[ ! $is_warp_endpoint ]] && is_warp_endpoint=$is_warp_def_endpoint
        [[ $is_warp_endpoint != *:* ]] && err "Endpoint ($is_warp_endpoint) 格式错误, 例如: $is_warp_def_endpoint"
        is_warp_host=${is_warp_endpoint%:*}
        is_warp_port=${is_warp_endpoint##*:}
        if [[ $is_warp_host == *:* ]]; then
            [[ $is_warp_host == \[*\] ]] || err "Endpoint ($is_warp_endpoint) 格式错误, IPv6 请用方括号包裹, 例如: [2606:4700:d0::a29f:c001]:2408"
            is_warp_host=${is_warp_host#[}
            is_warp_host=${is_warp_host%]}
        fi
        [[ ! $is_warp_host || ! $(is_test port "$is_warp_port") ]] && err "Endpoint ($is_warp_endpoint) 格式错误, 例如: $is_warp_def_endpoint"
        is_warp_addr_json=$(jq -R -c 'split(",")|map(gsub("\\s";""))|map(select(.!=""))' <<<"$is_warp_addr")
        [[ $is_warp_addr_json == '[]' ]] && err "WARP 地址 ($is_warp_addr) 格式错误."
        is_warp_new_json=$(jq --arg k "$is_warp_private_key" --arg pub "$is_warp_public_key" --arg h "$is_warp_host" --argjson p "$is_warp_port" --argjson a "$is_warp_addr_json" '
            .endpoints = ((.endpoints // [] | map(select(.tag != "warp"))) + [{type:"wireguard",tag:"warp",mtu:1280,address:$a,private_key:$k,peers:[{address:$h,port:$p,public_key:$pub,persistent_keepalive_interval:25,allowed_ips:["0.0.0.0/0","::/0"]}]}])' $is_config_json)
        ;;
    esac
    [[ ! $is_warp_new_json ]] && err "无法生成配置."
    is_warp_tmp=$is_config_json.warp-tmp
    cat <<<"$is_warp_new_json" >$is_warp_tmp
    chmod 600 $is_warp_tmp
    if ! $is_core_bin check -c $is_warp_tmp -C $is_conf_dir; then
        rm -f $is_warp_tmp
        err "配置测试失败, 未保存."
    fi
    mv -f $is_warp_tmp $is_config_json
    [[ ! $is_warp_no_restart ]] && manage restart &
}

warp_status() {
    is_warp_ep=$(jq -c '.endpoints[]?|select(.tag=="warp")' $is_config_json)
    msg "\n------------- WARP -------------"
    if [[ $is_warp_ep ]]; then
        msg "状态\t\t= $(_green 已设置)"
        msg "地址 (Address)\t= $(jq -r '.address|join(", ")' <<<$is_warp_ep)"
        msg "Endpoint\t= $(jq -r '.peers[0]|"\(.address):\(.port)"' <<<$is_warp_ep)"
    else
        msg "状态\t\t= $(_red 未设置)"
    fi
    [[ -f $is_warp_wgcf_bin ]] && msg "wgcf\t\t= $is_warp_wgcf_bin"
    msg "走 WARP 的域名:"
    is_warp_list_show=$(jq -r '.route.rules[]?|select(.outbound=="warp")|.domain_suffix[]?' $is_config_json)
    [[ $is_warp_list_show ]] && msg "$is_warp_list_show" || msg "(无)"
    msg
}
