package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// ss2022Method 是新建 Shadowsocks 2022 入口使用的 AEAD 方法。
// 16 字节密钥对应 aes-128-gcm，客户端和 Xray 两端都直接支持。
const ss2022Method = "2022-blake3-aes-128-gcm"

// newSS2022Key 生成 Xray/客户端共用的 Base64 密钥。
func newSS2022Key() (string, error) {
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("生成 Shadowsocks 2022 密钥失败")
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

func validSS2022Method(method string) bool {
	switch method {
	case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return true
	default:
		return false
	}
}

func validSS2022Key(key string) bool {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return false
	}
	return len(raw) == 16 || len(raw) == 32
}

// validSS2022KeyForMethod 校验密钥长度与 AEAD 方法匹配。
func validSS2022KeyForMethod(method, key string) bool {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return false
	}
	switch method {
	case "2022-blake3-aes-128-gcm":
		return len(raw) == 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return len(raw) == 32
	default:
		return false
	}
}
