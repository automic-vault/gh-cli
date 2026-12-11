//go:build darwin

package keyring

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVaultKey(t *testing.T) {
	require.Equal(t, "GH_TOKEN_GITHUB_COM", vaultKey("gh:github.com", ""))
	require.Equal(t, "GH_TOKEN_GITHUB_COM_MONA_LISA", vaultKey("gh:github.com", "mona-lisa"))
	require.Equal(t, "GH_TOKEN_GHE_EXAMPLE_COM_OCTO_CAT", vaultKey("gh:ghe.example.com", "octo_cat"))
}

func TestWriteCheckDoesNotSaveToVault(t *testing.T) {
	// This value cannot cross the XPC boundary. The probe must return before encoding it.
	require.NoError(t, set(WriteCheckService, WriteCheckUser, "\x00"))
}

func TestTokenRequestDetail(t *testing.T) {
	require.Equal(t, "gh needs the active GitHub token for github.com", tokenRequestDetail("gh:github.com", ""))
	require.Equal(t, "gh needs the GitHub token for github.com account monalisa", tokenRequestDetail("gh:github.com", "monalisa"))
}

func TestApprovalServiceRequirement(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "approval-requirement")
	if output, err := exec.Command("cc", "-fblocks", "-I.", "testdata/approval_requirement.c", "-o", binary).CombinedOutput(); err != nil {
		t.Fatalf("build requirement test: %v: %s", err, output)
	}
	if err := exec.Command(binary).Run(); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalEventNotice(t *testing.T) {
	require.Equal(t, "automic vault: human approval required\n", approvalEventNotice("human-approval-required"))
	require.Empty(t, approvalEventNotice("other-event"))
}

func TestApprovalDecisionNotice(t *testing.T) {
	require.Equal(t, "automic vault: approved\n", approvalDecisionNotice("approved"))
	require.Equal(t, "automic vault: denied\n", approvalDecisionNotice("denied"))
	require.Empty(t, approvalDecisionNotice("other-decision"))
}

func TestApprovalServiceUnavailableMessage(t *testing.T) {
	require.Equal(t,
		"Automic Vault approval service is blocked by this process's sandbox; retry with elevated permissions",
		approvalServiceUnavailableMessage(true))
	require.Equal(t,
		"Automic Vault approval service is not running; open the menu bar app",
		approvalServiceUnavailableMessage(false))
}
