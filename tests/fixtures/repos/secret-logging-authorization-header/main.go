package audit

import (
	"log"
	"net/http"
)

func RecordLogin(request *http.Request, logger *log.Logger) {
	token := request.Header.Get("Authorization")
	logger.Printf("login authorization=%s", token)
}
