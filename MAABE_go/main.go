package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fentec-project/gofe/abe"
)

type singleResult struct {
	Enc time.Duration
	Dec time.Duration
	Tot time.Duration
}

type BenchmarkResult struct {
	AttrCount   int     `json:"attr_count"`
	EncryptTime float64 `json:"encrypt_time_ms"`
	DecryptTime float64 `json:"decrypt_time_ms"`
	TotalTime   float64 `json:"total_time_ms"`
	Success     bool    `json:"success"`
}

func main() {
	repeat := 5
	outputFile := "maabe_bench.json"

	if len(os.Args) > 1 {
		fmt.Sscanf(os.Args[1], "%d", &repeat)
	}
	if len(os.Args) > 2 {
		outputFile = os.Args[2]
	}

	results := []BenchmarkResult{}

	// 固定全局 ID
	gid := "TestUser"

	// 属性数量从 5 到 50，每隔 5 测一次
	for n := 5; n <= 50; n += 5 {
		// 动态生成属性
		attributes1 := []string{}
		attributes2 := []string{}
		for i := 0; i < n/2; i++ {
			attributes1 = append(attributes1, fmt.Sprintf("university:attr%d", i))
			attributes2 = append(attributes2, fmt.Sprintf("college:attr%d", i))
		}

		// 策略 (简单 AND 连接)
		policy := strings.Join(attributes1, " AND ")
		if len(attributes2) > 0 {
			policy = fmt.Sprintf("(%s) OR (%s)", strings.Join(attributes1, " AND "), strings.Join(attributes2, " AND "))
		}

		success := false
		var samples []singleResult
		for i := 0; i < repeat; i++ {
			startTotal := time.Now()
			a := abe.NewMAABE()

			// 创建两个 authority
			university, err := a.NewMAABEAuth("university", attributes1)
			if err != nil {
				fmt.Printf("生成 authority university 失败: %v\n", err)
				continue
			}
			college, err := a.NewMAABEAuth("college", attributes2)
			if err != nil {
				fmt.Printf("生成 authority college 失败: %v\n", err)
				continue
			}

			msp, err := abe.BooleanToMSP(policy, false)
			if err != nil {
				fmt.Printf("策略生成失败: %v\n", err)
				continue
			}

			// 公钥集合
			pks := []*abe.MAABEPubKey{university.PubKeys(), college.PubKeys()}

			msg := "Hellohellohellohellohellohellohellohellohellohello"

			// 加密
			startEnc := time.Now()
			ct, err := a.Encrypt(msg, msp, pks)
			encTime := time.Since(startEnc)
			if err != nil {
				fmt.Printf("加密失败: %v\n", err)
				continue
			}

			// 生成用户密钥
			keys1, _ := university.GenerateAttribKeys(gid, attributes1)
			keys2, _ := college.GenerateAttribKeys(gid, attributes2)

			ks := append(keys1, keys2...)

			// 解密
			startDec := time.Now()
			recovered, err := a.Decrypt(ct, ks)
			decTime := time.Since(startDec)
			totalTime := time.Since(startTotal)

			if err == nil && recovered == msg {
				success = true
			}

			samples = append(samples, singleResult{
				Enc: encTime,
				Dec: decTime,
				Tot: totalTime,
			})
		}

		// 计算平均
		var avgEnc, avgDec, avgTot float64
		for _, s := range samples {
			avgEnc += float64(s.Enc.Microseconds())
			avgDec += float64(s.Dec.Microseconds())
			avgTot += float64(s.Tot.Microseconds())
		}
		count := float64(len(samples))
		if count > 0 {
			avgEnc /= count
			avgDec /= count
			avgTot /= count
		}

		results = append(results, BenchmarkResult{
			AttrCount:   n,
			EncryptTime: avgEnc / 1000.0,
			DecryptTime: avgDec / 1000.0,
			TotalTime:   avgTot / 1000.0,
			Success:     success,
		})
	}

	// 输出 JSON 文件
	file, err := os.Create(outputFile)
	if err != nil {
		fmt.Printf("写文件失败: %v\n", err)
		return
	}
	defer file.Close()

	enc := json.NewEncoder(file)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		fmt.Printf("JSON 编码失败: %v\n", err)
		return
	}

	fmt.Printf("MAABE 测试完成，结果已保存到 %s\n", outputFile)
}
