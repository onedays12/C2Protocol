package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"mtls/utils"
	"net"
	"os"
	"strings"
)

const (
	listenAddr = "192.168.3.1:8080"
	caCert     = "ca.pem"
	serverCert = "server.pem"
	serverKey  = "server-key.pem"
)

func main() {
	ln, err := ListenerStart(listenAddr)
	if err != nil {
		log.Fatalf("listener start: %v", err)
	}
	log.Printf("mTLS listener started on %s", listenAddr)
	acceptConnections(ln)
}

// 启动 mTLS 监听器
func ListenerStart(addr string) (net.Listener, error) {
	// 加载服务器证书
	cert, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		return nil, err
	}
	// 加载CA并放入池
	caPEM, err := os.ReadFile(caCert)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to parse CA certificate")
	}
	// TLS配置：强制双向TLS 1.3
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert, //mTLS与TLS的关键区别
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}
	return tls.Listen("tcp", addr, tlsConfig)
}

// 接受新连接
func acceptConnections(listener net.Listener) {
	for {
		rawConn, err := listener.Accept()
		if err != nil {
			// 监听器被关闭
			if opErr, ok := err.(*net.OpError); ok && opErr.Op == "accept" {
				break
			}
			log.Printf("accept error: %v", err)
			continue
		}
		log.Printf("new connection from %s", rawConn.RemoteAddr())
		go handleConnection(rawConn)
	}
}

// 处理单条连接
func handleConnection(conn net.Conn) {
	defer conn.Close()
	for {
		// 1. 读一条Beacon输出
		data, err := utils.ReadFrame(conn)
		if err != nil {
			if err != io.EOF {
				log.Printf("read error: %v", err)
			}
			return
		}
		log.Printf("output: %s\n", string(data))

		// 2. 从标准输入读一条命令
		fmt.Print("Cmd>>> ")
		cmdLine, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		cmdLine = strings.TrimRight(cmdLine, "\r\n")
		if cmdLine == "" {
			continue
		}

		// 3. 下发命令
		if err := utils.WriteFrame(conn, []byte(cmdLine)); err != nil {
			log.Printf("write error: %v", err)
			return
		}
	}
}
