package utils

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	FrameChunk = 8192 // 每帧 payload 的流式块大小
)

func WriteFrame(conn net.Conn, data []byte) error {
	// 1. 长度前缀
	if err := binary.Write(conn, binary.LittleEndian, uint32(len(data))); err != nil {
		return err
	}

	// 2. 分块写 payload
	var nw int
	for nw < len(data) {
		chunk := data[nw:]
		if len(chunk) > FrameChunk {
			chunk = chunk[:FrameChunk]
		}
		if _, err := conn.Write(chunk); err != nil {
			return err
		}
		nw += len(chunk)
	}
	return nil
}

// ReadFrame 先读长度前缀，再按 FrameChunk 流式读入并返回完整 payload
func ReadFrame(conn net.Conn) ([]byte, error) {
	// 1. 读长度
	var ln uint32
	if err := binary.Read(conn, binary.LittleEndian, &ln); err != nil {
		return nil, err
	}
	// 可选：做最大长度限制，防止恶意长度前缀
	if ln > 500*1024*1024 { // 例：500 MB 封顶
		return nil, fmt.Errorf("frame too large: %d", ln)
	}

	// 2. 按需分配，流式填充
	buf := make([]byte, ln)
	var off uint32
	for off < ln {
		readSize := FrameChunk
		if remain := ln - off; remain < FrameChunk {
			readSize = int(remain)
		}
		if _, err := io.ReadFull(conn, buf[off:off+uint32(readSize)]); err != nil {
			return nil, err
		}
		off += uint32(readSize)
	}
	return buf, nil
}
