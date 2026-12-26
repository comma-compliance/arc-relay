package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/comma-compliance/arc-relay/internal/mcp"
)

// Replace caller-supplied attribution after middleware, immediately before dispatch.
func attachCommunicationsOrigin(r *http.Request, server string, req *mcp.Request) error {
	if req.Method == "tools/list" && employeeRegistration.MatchString(server) {
		if len(req.Params) == 0 || string(req.Params) == "null" {
			req.Params = json.RawMessage("{}")
		}
	} else if req.Method != "tools/call" || !odooOriginRegistration(server) {
		return nil
	}
	user := UserFromContext(r.Context())
	if user == nil || user.Username == "" || user.ID == "" {
		return errors.New("missing Relay user")
	}
	origin := map[string]string{"relay_user_id": user.ID, "relay_username": user.Username}
	if key := APIKeyFromContext(r.Context()); key != nil {
		origin["relay_key_id"] = key.ID
		origin["relay_credential"] = key.Name
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(req.Params, &params); err != nil || params == nil {
		return errors.New("invalid call parameters")
	}
	meta := map[string]json.RawMessage{}
	if raw, ok := params["_meta"]; ok {
		if err := json.Unmarshal(raw, &meta); err != nil || meta == nil {
			return errors.New("invalid call metadata")
		}
	}
	meta["andersontech/relayOrigin"], _ = json.Marshal(origin)
	params["_meta"], _ = json.Marshal(meta)
	var err error
	req.Params, err = json.Marshal(params)
	return err
}

var employeeRegistration = regexp.MustCompile(`^odoo-((catalog|inventory|printing|communications|fulfillment|helpdesk|helpdesk-operator|inbound|itad|new-product-gui|order-status|quick-product|repair-warranty|repair-operator|plastic-bin|rma|rma-operator|messaging|seller-offers|shipping-quote)-(production|staging)|pc-assessment-staging)-user-[a-z0-9][a-z0-9-]{0,63}$`)

func odooOriginRegistration(server string) bool {
	if employeeRegistration.MatchString(server) {
		return true
	}
	for _, profile := range []string{"drive-bays", "drive-labels", "drive-resolution", "drive-inventory"} {
		if server == profile+"-production" || server == profile+"-staging" {
			return true
		}
	}
	for _, name := range []string{
		"odoo-communications", "odoo-fulfillment", "odoo-helpdesk", "odoo-helpdesk-operator",
		"odoo-inbound", "odoo-itad", "odoo-new-product-gui", "odoo-order-status", "odoo-plastic-bin", "odoo-quick-product",
		"odoo-repair-warranty", "odoo-rma", "odoo-rma-operator",
	} {
		if server == name+"-production" || strings.HasPrefix(server, name+"-staging-") {
			return true
		}
	}
	return false
}

// Check the final call after middleware. Employee registrations require explicit
// profile grants even when the credential owner administers Relay.
func (s *Server) employeeCallAllowed(r *http.Request, serverID string, req *mcp.Request) bool {
	user := UserFromContext(r.Context())
	if user == nil || user.ProfileID == nil || s.profileStore == nil {
		return false
	}
	var call struct {
		Name      string                     `json:"name"`
		Arguments map[string]json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(req.Params, &call) != nil || call.Name == "" {
		return false
	}
	names := []string{call.Name}
	if call.Name == "create_plastic_bins" && call.Arguments["printer_id"] != nil && string(call.Arguments["printer_id"]) != "null" {
		names = append(names, "print_plastic_bin_labels")
	}
	for _, name := range names {
		if ok, err := s.profileStore.CheckPermission(*user.ProfileID, serverID, "tool", name); err != nil || !ok {
			return false
		}
	}
	return true
}
