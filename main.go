package main

import (
	"fmt"
	"log"
	"os"
)

func main() {
	cfg := &BootConfig{
		DBPath:    "./data.db",
		TPMDevice: "/dev/tpmrm0",
	}

	var tpmProvider TPMProvider
	var err error

	if os.Getenv("MOCK_TPM") == "1" {
		tpmProvider = &mockTPM{}
		fmt.Println("Using MOCK TPM")
	} else {
		tpmProvider, err = NewTPM(TPM20, cfg.TPMDevice)
		if err != nil {
			log.Printf("TPM error: %v", err)
			return
		}
	}

	database := NewSQLCipher()
	bootHandler := NewBoot(cfg, tpmProvider, database)

	result, err := bootHandler.Run()
	if err != nil {
		log.Printf("Boot error: %v", err)
		return
	}

	if result.FirstBoot {
		fmt.Println("First boot - ID:", result.ID)
	} else {
		fmt.Println("Subsequent boot - ID:", result.ID)
	}
}
