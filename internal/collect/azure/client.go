package azure

import (
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// NewDefaultQuerier authenticates with azidentity's default chain (environment,
// workload identity, managed identity, Azure CLI). The identity needs only the
// Reader role on the scoped subscriptions; Resource Graph cannot modify anything.
func NewDefaultQuerier() (*ARG, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azure credential: %w", err)
	}
	return NewARG(cred, nil)
}
