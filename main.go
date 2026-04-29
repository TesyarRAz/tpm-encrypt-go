package main

import (
	"fmt"
	"log"
	"os"
)

func main() {
	cfg := &BootConfig{
		DBPath:    "./data.db",
		TPMDevice: os.Getenv("TPM_DEVICE"),
	}

	if cfg.TPMDevice == "" {
		cfg.TPMDevice = "/dev/tpmrm0"
	}

	tpmProvider, err := NewTPM(TPM20, cfg.TPMDevice)
	if err != nil {
		log.Printf("TPM error: %v", err)
		return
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

		result, err := database.Query("SELECT * FROM devices")
		if err != nil {
			log.Printf("Database error: %v", err)
			return
		}
		for result.Next() {
			var id string
			var name string
			var authorizedAt int64
			var lastUsed int64
			if err := result.Scan(&id, &name, &authorizedAt, &lastUsed); err != nil {
				log.Printf("Database error: %v", err)
				return
			}
			fmt.Println(id, name, authorizedAt, lastUsed)
		}
	}
}
