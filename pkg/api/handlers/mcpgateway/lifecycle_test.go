package mcpgateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/obot-platform/mmmcp"
	"github.com/obot-platform/obot/apiclient/types"
	"github.com/obot-platform/obot/pkg/api"
	gatewayclient "github.com/obot-platform/obot/pkg/gateway/client"
	gatewaytypes "github.com/obot-platform/obot/pkg/gateway/types"
	obotmcp "github.com/obot-platform/obot/pkg/mcp"
	"github.com/obot-platform/obot/pkg/principal"
	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authentication/user"
)

func TestCompositeLoopbackTokenRecordsCaller(t *testing.T) {
	now := time.Now()
	userExtra := map[string][]string{
		"email": {"alice@example.com"},
	}
	principal.RecordKind(userExtra, types.PrincipalKindUser)

	for _, tt := range []struct {
		name   string
		caller user.Info
		// wantKind is the principal kind the token records, which NewToken derives from the subject when empty.
		wantKind string
	}{
		{
			name: "person",
			caller: &user.DefaultInfo{
				Name: "alice",
				UID:  "7",
				Extra: map[string][]string{
					"email": {"alice@example.com"},
				},
			},
		},
		{
			name: "user",
			caller: &user.DefaultInfo{
				Name:  "alice",
				UID:   "7",
				Extra: userExtra,
			},
			wantKind: string(types.PrincipalKindUser),
		},
		{
			// The agent with the user's numeric ID is recorded as itself, so the loopback authenticates as the agent.
			name:     "agent",
			caller:   gatewayclient.AgentUserInfo(&gatewaytypes.Agent{ID: 7, DisplayName: "nightly build"}, []string{types.GroupMCP, types.GroupAuthenticated}, nil),
			wantKind: string(types.PrincipalKindAgent),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := compositeLoopbackTokenContext(tt.caller, "https://obot.example.com/mcp-connect-composite/vmcp1", "vmcp1", []string{"component"}, "vmcpi1connection", now)
			require.Equal(t, "vmcpi1connection", got.OAuthConnectionID)

			if got.UserID != tt.caller.GetUID() {
				t.Errorf("token user = %q, want the caller %q", got.UserID, tt.caller.GetUID())
			}
			if got.PrincipalKind != tt.wantKind {
				t.Errorf("token principal kind = %q, want %q", got.PrincipalKind, tt.wantKind)
			}
		})
	}
}

func TestCompositeAuthorizationPolicyForVMCPAndClaudeEnvironment(t *testing.T) {
	for _, test := range []struct {
		name        string
		groups      []string
		runtime     types.Runtime
		wantDefer   bool
		wantPartial bool
		wantClaude  bool
	}{
		{
			name:   "external MCP",
			groups: []string{types.GroupMCP},
		},
		{
			name:   "external admin",
			groups: types.RoleAdmin.RoleGroups(),
		},
		{
			name:       "Claude environment",
			groups:     []string{types.GroupMCP, types.GroupClaudeEnvironment},
			wantDefer:  true,
			wantClaude: true,
		},
		{
			name:        "vMCP for agent session",
			groups:      []string{types.GroupMCP},
			runtime:     types.RuntimeVMCP,
			wantDefer:   true,
			wantPartial: true,
		},
		{
			name:        "vMCP for Claude environment",
			groups:      []string{types.GroupMCP, types.GroupClaudeEnvironment},
			runtime:     types.RuntimeVMCP,
			wantDefer:   true,
			wantPartial: true,
			wantClaude:  true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			caller := &user.DefaultInfo{UID: "7", Groups: test.groups}
			serverConfig := obotmcp.ServerConfig{Runtime: test.runtime}
			cfg, err := compositeConfig(api.Context{User: caller}, serverConfig)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DeferAuthorization != test.wantDefer || cfg.PartialAuthorization != test.wantPartial {
				t.Fatalf("authorization policy = defer:%v partial:%v, want defer:%v partial:%v", cfg.DeferAuthorization, cfg.PartialAuthorization, test.wantDefer, test.wantPartial)
			}
			// The signed identity must preserve the Claude group across loopback forwarding.
			token := compositeLoopbackTokenContext(caller, "https://obot.example/mcp-connect-composite/vmcp1", "vmcp1", []string{"component"}, "vmcpi1connection", time.Now())
			if got := slices.Contains(token.UserGroups, types.GroupClaudeEnvironment); got != test.wantClaude {
				t.Fatalf("loopback Claude group = %v, want %v", got, test.wantClaude)
			}
			forwarded := &user.DefaultInfo{UID: token.UserID, Groups: token.UserGroups}
			forwardedConfig, err := compositeConfig(api.Context{User: forwarded}, serverConfig)
			if err != nil {
				t.Fatal(err)
			}
			if forwardedConfig.DeferAuthorization != test.wantDefer || forwardedConfig.PartialAuthorization != test.wantPartial {
				t.Fatalf("forwarded authorization policy = defer:%v partial:%v, want defer:%v partial:%v", forwardedConfig.DeferAuthorization, forwardedConfig.PartialAuthorization, test.wantDefer, test.wantPartial)
			}
		})
	}
}

func TestCompositeAuthorizationLookupUsesAuthenticatedRequest(t *testing.T) {
	called := false
	lookup := compositeAuthorizationURLs(func(req api.Context) ([]mmmcp.AuthorizationURL, error) {
		called = true
		require.Equal(t, "42", req.User.GetUID())
		require.Equal(t, "vmcpi1user", req.PathValue("mcp_id"))
		return nil, nil
	})
	_, err := lookup(t.Context())
	require.Error(t, err)
	request := httptest.NewRequest(http.MethodPost, "/mcp-connect-composite/vmcpi1user", nil)
	request.SetPathValue("mcp_id", "vmcpi1user")
	req := api.Context{Request: request, User: &user.DefaultInfo{UID: "42", Groups: []string{types.GroupMCP}}}
	links, err := lookup(context.WithValue(t.Context(), compositeAPIContextKey{}, req))
	require.NoError(t, err)
	require.Empty(t, links)
	require.False(t, called)

	req.User = &user.DefaultInfo{UID: "42", Groups: []string{types.GroupMCP, types.GroupClaudeEnvironment}}
	_, err = lookup(context.WithValue(t.Context(), compositeAPIContextKey{}, req))
	require.NoError(t, err)
	require.True(t, called)
}
