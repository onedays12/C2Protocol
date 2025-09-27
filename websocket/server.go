package main

import (
	"bufio"
	"fmt"
	"github.com/gorilla/websocket"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

/*  全局升级器  */
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

const (
	HOST = "192.168.3.1"
	PORT = "8080"
)

func main() {
	srv, err := ListenerStart(fmt.Sprintf("%s:%s", HOST, PORT))
	if err != nil {
		log.Fatal(err)
	}

	// 优雅退出
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Println("shutting down...")
	srv.Close()
}

// ListenerStart 启动 HTTP监听器
func ListenerStart(addr string) (*http.Server, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", acceptConnections) // 把 WS 升级路径挂进去

	srv := &http.Server{Addr: addr, Handler: mux}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()
	log.Println("websocket listener started on", addr)
	return srv, nil
}

// acceptConnections HTTP升级到WS后，把连接交给handleConnection
func acceptConnections(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("upgrade: %v", err)
		return
	}
	log.Printf("new websocket %v", conn.RemoteAddr())
	// 一条 goroutine 对应一条 WS 连接
	go handleConnection(conn)
}

// handleConnection 从socket中读写数据
func handleConnection(conn *websocket.Conn) {
	defer conn.Close()

	// 心跳包
	_, online, _ := conn.ReadMessage()
	log.Printf("online: %s", online)
	conn.WriteMessage(websocket.TextMessage, []byte("server ok"))

	for {

		// 从标准输入中读取命令
		fmt.Print("Cmd>>> ")
		cmdLine, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		cmdLine = strings.TrimRight(cmdLine, "\r\n")
		if cmdLine == "" {
			continue
		}

		// 下发命令
		if err := conn.WriteMessage(websocket.TextMessage, []byte(cmdLine)); err != nil {
			break
		}

		// 读取回显
		_, msg, err := conn.ReadMessage()

		// 用来区分正常关闭还是异常断开。
		if err != nil {
			if websocket.IsUnexpectedCloseError(err,
				websocket.CloseGoingAway, websocket.CloseNormalClosure) {
				log.Printf("abnormal close: %v", err)
			} else {
				log.Println("client closed")
			}
			break
		}

		// 输出任务数据
		log.Printf("output: %s\n", string(msg))

	}
}
