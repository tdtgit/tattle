package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "clean":
	case "tcp":
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err == nil {
			_ = syscall.Connect(fd, &syscall.SockaddrInet4{Port: 443, Addr: [4]byte{192, 0, 2, 1}})
			_ = syscall.Close(fd)
		}
	case "dns":
		pkt := append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 7)
		pkt = append(pkt, "example"...)
		pkt = append(pkt, 3)
		pkt = append(pkt, "com"...)
		pkt = append(pkt, 0, 0, 1, 0, 1)
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if err == nil {
			_ = syscall.Sendto(fd, pkt, 0, &syscall.SockaddrInet4{Port: 53, Addr: [4]byte{192, 0, 2, 53}})
			_ = syscall.Close(fd)
		}
	case "tcp-result":
		var err error
		fd, sockErr := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if sockErr != nil {
			err = sockErr
		} else {
			err = syscall.Connect(fd, &syscall.SockaddrInet4{Port: 443, Addr: [4]byte{192, 0, 2, 1}})
			_ = syscall.Close(fd)
		}
		fmt.Printf("CONNECT_ERR=%v\n", err)
	case "dns-result":
		pkt := append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 7)
		pkt = append(pkt, "example"...)
		pkt = append(pkt, 3)
		pkt = append(pkt, "com"...)
		pkt = append(pkt, 0, 0, 1, 0, 1)
		var err error
		fd, sockErr := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if sockErr != nil {
			err = sockErr
		} else {
			err = syscall.Sendto(fd, pkt, 0, &syscall.SockaddrInet4{Port: 53, Addr: [4]byte{192, 0, 2, 53}})
			_ = syscall.Close(fd)
		}
		fmt.Printf("SENDTO_ERR=%v\n", err)
	case "dns-connected-result":
		pkt := append([]byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 7)
		pkt = append(pkt, "example"...)
		pkt = append(pkt, 3)
		pkt = append(pkt, "com"...)
		pkt = append(pkt, 0, 0, 1, 0, 1)
		var err error
		fd, sockErr := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if sockErr != nil {
			err = sockErr
		} else {
			err = syscall.Connect(fd, &syscall.SockaddrInet4{Port: 53, Addr: [4]byte{192, 0, 2, 53}})
			if err == nil {
				err = sendmmsg(fd, pkt)
			}
			_ = syscall.Close(fd)
		}
		fmt.Printf("DNS_CONNECTED_ERR=%v\n", err)
	case "child":
		cmd := exec.Command(os.Args[0], "tcp")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()
	case "sigterm":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		fmt.Println("READY")
		<-ch
	default:
		os.Exit(1)
	}
}
