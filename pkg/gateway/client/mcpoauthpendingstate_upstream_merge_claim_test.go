package client

// Fork-only guarantees that meet upstream v0.28.0 code (VD-7833): the fork's
// callback claim must also hide a state from upstream's live-attempt lookup, and
// the fork's commit paths must carry upstream's challenge onto the stored grant.
// Upstream v0.28.2 inserted initiatorUserID beside userID in the fork's create
// signatures, where a swapped or shifted argument still compiles, so the stored
// state must round-trip every positional value. Kept in its own file so an
// upstream sync cannot drop these tests by merging over a shared one.

import (
	"testing"

	v1 "github.com/obot-platform/obot/pkg/storage/apis/obot.obot.ai/v1"
	storagescheme "github.com/obot-platform/obot/pkg/storage/scheme"
	"github.com/obot-platform/obot/pkg/system"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestFindMCPOAuthPendingStateIgnoresClaimedState(t *testing.T) {
	client := newTestClient(t)
	require.NoError(t, client.CreateMCPOAuthPendingState(t.Context(), "user", "user", "component", "https://provider/mcp", "", "request", "state", "verifier", "resource", &oauth2.Config{ClientID: "registered"}, "challenge"))

	_, err := client.FindMCPOAuthPendingState(t.Context(), "user", "component", "https://provider/mcp", "request", "challenge")
	require.NoError(t, err)

	_, err = client.ClaimMCPOAuthPendingState(t.Context(), "state")
	require.NoError(t, err)

	_, err = client.FindMCPOAuthPendingState(t.Context(), "user", "component", "https://provider/mcp", "request", "challenge")
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
}

func TestCreateMCPOAuthPendingStateWithTunnelStoresEachPositionalValue(t *testing.T) {
	c := newFenceTestClient(t, true)
	seedFenceTestCredential(t, c, fenceTestEntry, fenceTestSecrets("client-1", "secret-1", "generation-1"))

	require.NoError(t, c.CreateMCPOAuthPendingStateWithTunnel(t.Context(), "owner-user", "initiator-user", fenceTestMCPID, fenceTestURL, "tunnel-1", "request-1", fenceTestEntry, "state-1", "verifier-1", "https://resource.example", &oauth2.Config{ClientID: "client-1", ClientSecret: "secret-1"}, "challenge-1"))

	pending, err := c.GetMCPOAuthPendingState(t.Context(), "state-1")
	require.NoError(t, err)
	require.Equal(t, "owner-user", pending.UserID)
	require.Equal(t, "initiator-user", pending.InitiatorUserID)
	require.Equal(t, fenceTestMCPID, pending.MCPID)
	require.Equal(t, fenceTestURL, pending.URL)
	require.Equal(t, "tunnel-1", pending.TunnelName)
	require.Equal(t, "request-1", pending.OAuthAuthRequestID)
	require.Equal(t, fenceTestEntry, pending.CatalogEntryName)
	require.Equal(t, "verifier-1", pending.Verifier)
	require.Equal(t, "https://resource.example", pending.ResourceURL)
	require.Equal(t, "generation-1", pending.CatalogCredentialGeneration)
}

func TestCommitMCPOAuthPendingStateTokenKeepsUpstreamChallenge(t *testing.T) {
	t.Run("unfenced grant", func(t *testing.T) {
		client := newTestClient(t)
		// The commit path resolves the catalog entry of a row that records none, so
		// the MCP must exist; a non-catalog server leaves the grant unfenced.
		client.storageClient = clientfake.NewClientBuilder().
			WithScheme(storagescheme.Scheme).
			WithObjects(&v1.MCPServer{Namespace: system.DefaultNamespace, Name: "component"}).
			Build()
		conf := &oauth2.Config{ClientID: "registered"}
		require.NoError(t, client.CreateMCPOAuthPendingState(t.Context(), "user", "user", "component", "https://provider/mcp", "", "request", "state", "verifier", "resource", conf, "challenge"))
		pending, err := client.ClaimMCPOAuthPendingState(t.Context(), "state")
		require.NoError(t, err)

		require.NoError(t, client.CommitMCPOAuthPendingStateToken(t.Context(), pending, pending.OAuthAuthRequestID, conf, &oauth2.Token{AccessToken: "access"}))

		stored, err := client.GetMCPOAuthToken(t.Context(), "user", "component", "https://provider/mcp", "")
		require.NoError(t, err)
		require.Equal(t, "challenge", stored.UpstreamChallenge)
	})

	t.Run("catalog generation fenced grant", func(t *testing.T) {
		c := newFenceTestClient(t, true)
		seedFenceTestCredential(t, c, fenceTestEntry, fenceTestSecrets("client-1", "secret-1", "generation-1"))
		conf := &oauth2.Config{ClientID: "client-1", ClientSecret: "secret-1"}
		require.NoError(t, c.CreateMCPOAuthPendingStateWithTunnel(t.Context(), fenceTestUser, fenceTestUser, fenceTestMCPID, fenceTestURL, "", "request-1", fenceTestEntry, "state-1", "verifier", "", conf, "challenge"))
		pending, err := c.ClaimMCPOAuthPendingState(t.Context(), "state-1")
		require.NoError(t, err)
		require.Equal(t, "generation-1", pending.CatalogCredentialGeneration)

		require.NoError(t, c.CommitMCPOAuthPendingStateToken(t.Context(), pending, pending.OAuthAuthRequestID, conf, &oauth2.Token{AccessToken: "access"}))

		stored, err := c.GetMCPOAuthToken(t.Context(), fenceTestUser, fenceTestMCPID, fenceTestURL, "")
		require.NoError(t, err)
		require.Equal(t, "challenge", stored.UpstreamChallenge)
	})
}
