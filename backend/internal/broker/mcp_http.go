package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	env "github.com/nlstn/delegrove/backend/internal/environment"
)

const mcpBodyLimit = 16 << 10
const mcpProtocol = "2025-11-25"

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func rpcResult(w http.ResponseWriter, id json.RawMessage, result any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(mcpResponse{JSONRPC: "2.0", ID: id, Result: result})
}
func rpcFail(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(mcpResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}})
}
func validRPCID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true
	} // notification
	if len(id) > 128 {
		return false
	}
	var str string
	if len(id) > 0 && id[0] == '"' && json.Unmarshal(id, &str) == nil {
		if len(str) == 0 || len(str) > 64 {
			return false
		}
		for _, c := range str {
			if c < 33 || c > 126 {
				return false
			}
		}
		return true
	}
	n, e := strconv.ParseInt(string(id), 10, 64)
	return e == nil && n >= 0
}
func exactKeys(raw []byte, allowed ...string) bool {
	var fields map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	for k := range fields {
		found := false
		for _, a := range allowed {
			if k == a {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func decodeMCPRequest(data []byte) (mcpRequest, error) {
	if len(data) > mcpBodyLimit || !exactKeys(data, "jsonrpc", "id", "method", "params") {
		return mcpRequest{}, ErrInvalid
	}
	p, e := env.DecodeStrict[mcpRequest](bytes.NewReader(data))
	if e != nil || p.JSONRPC != "2.0" || !validRPCID(p.ID) || len(p.Method) == 0 || len(p.Method) > 80 {
		return mcpRequest{}, ErrInvalid
	}
	if len(p.Params) > 0 {
		trimmed := bytes.TrimSpace(p.Params)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return mcpRequest{}, ErrInvalid
		}
	}
	return p, nil
}
func mcpVersion(v string) bool {
	return v == "2025-03-26" || v == "2025-06-18" || v == mcpProtocol
}
func mcpEmptyParams(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	return exactKeys(raw, "_meta")
}
func mcpInitialize(raw []byte) (string, error) {
	if !exactKeys(raw, "protocolVersion", "capabilities", "clientInfo", "_meta") {
		return "", ErrInvalid
	}
	var p struct {
		ProtocolVersion string          `json:"protocolVersion"`
		Capabilities    json.RawMessage `json:"capabilities"`
		ClientInfo      json.RawMessage `json:"clientInfo"`
		Meta            json.RawMessage `json:"_meta,omitempty"`
	}
	if json.Unmarshal(raw, &p) != nil || len(p.ProtocolVersion) == 0 || len(p.ProtocolVersion) > 20 || len(p.ClientInfo) == 0 || len(p.Capabilities) == 0 {
		return "", ErrInvalid
	}
	for _, v := range []json.RawMessage{p.ClientInfo, p.Capabilities} {
		var obj map[string]json.RawMessage
		if json.Unmarshal(v, &obj) != nil || obj == nil {
			return "", ErrInvalid
		}
	}
	if mcpVersion(p.ProtocolVersion) {
		return p.ProtocolVersion, nil
	}
	return mcpProtocol, nil
}
func mcpCallArgs(raw []byte) (JiraIssueArgs, error) {
	if !exactKeys(raw, "name", "arguments", "_meta") {
		return JiraIssueArgs{}, ErrInvalid
	}
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      json.RawMessage `json:"_meta,omitempty"`
	}
	if json.Unmarshal(raw, &p) != nil || p.Name != JiraGetIssueTool {
		return JiraIssueArgs{}, ErrInvalid
	}
	return DecodeJiraIssueArgs(p.Arguments)
}
func mcpToolError(w http.ResponseWriter, id json.RawMessage, e error) {
	msg := "Jira issue unavailable or not authorized."
	if errors.Is(e, ErrJiraRateLimited) {
		msg = "Jira rate limit reached."
	}
	if errors.Is(e, ErrConflict) {
		msg = "An authorized tool call is already running."
	}
	rpcResult(w, id, map[string]any{"content": []map[string]string{{"type": "text", "text": msg}}, "isError": true})
}

// Narrow stateless legacy Streamable HTTP implementation. No session ID,
// SSE endpoint, general resources, prompts, arbitrary method, batch, OAuth
// or public grant route. Every request has an independently verified mTLS
// workload identity and explicitly scoped broker ticket.
func (b *Broker) serveMCP(w http.ResponseWriter, r *http.Request, digest string, proof WorkloadProof) {
	if len(r.Header.Values("Origin")) != 0 || r.Header.Get("Upgrade") != "" || len(r.Header.Values("Mcp-Session-Id")) != 0 {
		proxyError(w, 400, "invalid_request", 0)
		return
	}
	versions := r.Header.Values("MCP-Protocol-Version")
	if len(versions) > 1 || (len(versions) == 1 && !mcpVersion(versions[0])) {
		proxyError(w, 400, "invalid_request", 0)
		return
	}
	auth, e := b.mcpCheck(r.Context(), digest, proof)
	if e != nil {
		authError(w, e)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
		proxyError(w, 400, "invalid_request", 0)
		return
	}
	// Legacy Streamable HTTP permits a single JSON response without opening a
	// stream. If Accept is present the caller must be able to consume JSON.
	accept := r.Header.Get("Accept")
	if accept != "" && !strings.Contains(accept, "application/json") && !strings.Contains(accept, "*/*") {
		proxyError(w, 400, "invalid_request", 0)
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpBodyLimit))
	if e != nil {
		proxyError(w, 400, "invalid_request", 0)
		return
	}
	req, e := decodeMCPRequest(data)
	if e != nil {
		rpcFail(w, nil, -32600, "Invalid request.")
		return
	}
	if len(req.ID) == 0 {
		if req.Method == "notifications/initialized" && mcpEmptyParams(req.Params) {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		// No notification can invoke a tool. Unsupported notifications receive
		// no JSON-RPC response and no side effects.
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch req.Method {
	case "initialize":
		version, e := mcpInitialize(req.Params)
		if e != nil {
			rpcFail(w, req.ID, -32602, "Invalid parameters.")
			return
		}
		rpcResult(w, req.ID, map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]bool{"listChanged": false}}, "serverInfo": map[string]string{"name": "delegrove-jira", "version": "1.0.0"}})
	case "ping":
		if !mcpEmptyParams(req.Params) {
			rpcFail(w, req.ID, -32602, "Invalid parameters.")
			return
		}
		rpcResult(w, req.ID, map[string]any{})
	case "tools/list":
		if !mcpEmptyParams(req.Params) {
			rpcFail(w, req.ID, -32602, "Invalid parameters.")
			return
		}
		current, e := b.mcpCheck(r.Context(), digest, proof)
		if e != nil {
			authError(w, e)
			return
		}
		rpcResult(w, req.ID, map[string]any{"tools": []JiraToolDefinition{current.jira.definition}})
	case "tools/call":
		args, e := mcpCallArgs(req.Params)
		if e != nil {
			rpcFail(w, req.ID, -32602, "Invalid tool or arguments.")
			return
		}
		if _, _, ok := jiraProject(auth.jira.approval, args.Key); !ok {
			mcpToolError(w, req.ID, ErrDenied)
			return
		}
		out, e := b.invokeMCPJira(r.Context(), digest, proof, args)
		if e != nil {
			mcpToolError(w, req.ID, e)
			return
		}
		payload, e := json.Marshal(out)
		if e != nil {
			mcpToolError(w, req.ID, ErrUnavailable)
			return
		}
		// Keep the text explicit and inert. Do not pass through the provider's raw
		// response, URLs, credentials or other executable content.
		if _, e = b.mcpCheck(r.Context(), digest, proof); e != nil {
			authError(w, e)
			return
		}
		rpcResult(w, req.ID, map[string]any{"content": []map[string]string{{"type": "text", "text": string(payload)}}, "isError": false})
	default:
		rpcFail(w, req.ID, -32601, "Method not found.")
	}
}
