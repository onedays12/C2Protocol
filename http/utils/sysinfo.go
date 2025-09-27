package utils

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

var Kernel32 = syscall.NewLazyDLL("Kernel32.dll")

// ip2int 将 IPv4 字符串转换为 uint32（网络字节序）
func ip2int(ipStr string) uint32 {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return 0
	}
	// To4 返回 4 字节切片，直接强转再反转
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
}

// GetInternalIp 返回本机第一个非回环 IPv4 地址（uint32）
func GetInternalIp() uint32 {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return 0
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
			if v4 := ipNet.IP.To4(); v4 != nil {
				return ip2int(v4.String())
			}
		}
	}
	return 0
}

// 获取域名（Windows下为WORKGROUP或域名，Linux下为主机名）
func GetDomain() string {
	if runtime.GOOS == "windows" {
		// Windows下尝试获取USERDOMAIN
		return os.Getenv("USERDOMAIN")
	}
	// Linux下用主机名
	name, _ := os.Hostname()
	return name
}

func GetCodePageANSI() int32 {

	getACP := Kernel32.NewProc("GetACP")

	// 若过程不存在，返回 0
	if err := getACP.Find(); err != nil {
		return 0
	}

	acp, _, _ := getACP.Call()
	if acp == 0 {
		return 0
	}
	return int32(acp)
}

// 获取计算机名
func GetComputerName() string {
	name, _ := os.Hostname()
	return name
}

// 获取用户名
func GetUsername() string {
	if u, err := user.Current(); err == nil {
		// Windows下user.Current().Username可能是"DOMAIN\\User"
		parts := strings.Split(u.Username, "\\")
		return parts[len(parts)-1]
	}
	return ""
}

// 获取当前进程名
func GetProcessName() string {
	return filepath.Base(os.Args[0])
}
