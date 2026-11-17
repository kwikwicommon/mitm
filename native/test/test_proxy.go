package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"time"
)

func main() {
	// Configure the proxy.
	proxyURL, err := url.Parse("http://127.0.0.1:8880")
	if err != nil {
		log.Fatal("Failed to parse proxy URL:", err)
	}

	// Create the HTTP client.
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
		Timeout: 10 * time.Second,
	}

	// Test a GET request.
	fmt.Println("Testing GET request...")
	resp, err := client.Get("http://localhost:8080")
	if err != nil {
		log.Fatal("GET request failed:", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal("Failed to read response:", err)
	}
	fmt.Printf("GET response status code: %d\n", resp.StatusCode)
	fmt.Printf("GET response body length: %d\n", len(body))
	fmt.Printf("GET response body: %s\n", body)

	// // Test a POST request.
	// fmt.Println("\nTesting POST request...")
	// resp, err = client.Post("http://www.baidu.com", "text/plain", nil)
	// if err != nil {
	// 	log.Fatal("POST request failed:", err)
	// }
	// defer resp.Body.Close()

	// body, err = io.ReadAll(resp.Body)
	// if err != nil {
	// 	log.Fatal("Failed to read response:", err)
	// }
	// fmt.Printf("POST response status code: %d\n", resp.StatusCode)
	// fmt.Printf("POST response body length: %d\n", len(body))

	// // Test an HTTPS request.
	// fmt.Println("\nTesting HTTPS request...")
	// resp, err = client.Get("https://www.baidu.com")
	// if err != nil {
	// 	log.Fatal("HTTPS request failed:", err)
	// }
	// defer resp.Body.Close()

	// body, err = io.ReadAll(resp.Body)
	// if err != nil {
	// 	log.Fatal("Failed to read response:", err)
	// }
	// fmt.Printf("HTTPS response status code: %d\n", resp.StatusCode)
	// fmt.Printf("HTTPS response body length: %d\n", len(body))
}
