package vm

import (
	"bytes"
	"fmt"
	"math/big"
	"os"

	lru "github.com/hashicorp/golang-lru"

	"github.com/PlatONnetwork/PlatON-Go/common"
	"github.com/PlatONnetwork/PlatON-Go/common/hawkingaudit"
	"github.com/PlatONnetwork/PlatON-Go/crypto"
	"github.com/PlatONnetwork/PlatON-Go/rlp"
	"github.com/PlatONnetwork/PlatON-Go/x/gov"
)

const hawkingWasmAuditEnv = "PLATON_HAWKING_WASM_AUDIT"

// Cache resource verdicts, including passes, independently of compiled modules.
var wasmAuditResults, _ = lru.New(1024)

func (evm *EVM) auditLegacyWasmResources(operation string, codeAddr common.Address, code []byte) {
	if len(code) < InterpTypeLen || os.Getenv(hawkingWasmAuditEnv) != "1" || evm.Config.Simulation ||
		!CanUseWASMInterp(code) || !hawkingaudit.Enabled(evm.StateDB) || evm.StateDB.TxHash() == (common.Hash{}) ||
		gov.HawkingActive(evm.ChainConfig(), evm.Context.BlockNumber, evm.StateDB) {
		return
	}
	codeHash := crypto.Keccak256Hash(code)
	result, cached := wasmAuditResults.Get(codeHash)
	if !cached {
		result = wasmAuditRejection(code)
		wasmAuditResults.Add(codeHash, result)
	}
	if reason := result.(string); reason != "" {
		hawkingaudit.Record(evm.StateDB, hawkingaudit.Event{
			Kind: hawkingaudit.LegacyWASMResourceLimit, Operation: operation,
			Contract: codeAddr.Hex(), CodeHash: codeHash.Hex(), Reason: reason,
		})
	}
}

func wasmAuditRejection(code []byte) (reason string) {
	// A diagnostic failure must never escape into historical execution.
	defer func() {
		if r := recover(); r != nil {
			reason = fmt.Sprintf("WASM resource precheck panicked: %v", r)
		}
	}()
	if err := checkChainWasmResources(code); err != nil {
		if limit, ok := err.(wasmModuleLimitError); ok {
			return string(limit)
		}
		return err.Error()
	}
	return ""
}

func (evm *EVM) auditReadOnlyTransfer(operation string, from, to common.Address, amount *big.Int) {
	if evm.auditReadOnly && amount.Sign() > 0 {
		hawkingaudit.Record(evm.StateDB, hawkingaudit.Event{
			Kind: "legacy_read_only_value_change", Operation: operation, ReadOnly: true,
			From: from.Hex(), To: to.Hex(), Amount: amount.String(),
		})
	}
}

// startLegacySystemContractAudit measures the changes made by a call in a
// context rejected under Hawking. The execution journal removes this event if
// this frame or a parent later reverts.
func (evm *EVM) startLegacySystemContractAudit(contract *Contract, input []byte, readOnly bool) func() {
	state, ok := evm.StateDB.(interface {
		hawkingaudit.Recorder
		AccountingAuditMark() int
		AccountingAuditChanges(int) ([]hawkingaudit.BalanceChange, bool)
	})
	if !ok || !state.AccountingAuditEnabled() {
		return nil
	}
	mark := state.AccountingAuditMark()
	snapshots, _ := evm.SnapshotDB.(interface{ AccountingAuditMark(common.Hash) int })
	var snapshotMark int
	if snapshots != nil {
		snapshotMark = snapshots.AccountingAuditMark(evm.Context.BlockHash)
	}
	return func() {
		changes, storageChanged := state.AccountingAuditChanges(mark)
		snapshotChanged := snapshots != nil && snapshots.AccountingAuditMark(evm.Context.BlockHash) > snapshotMark
		if len(changes) == 0 && !storageChanged && !snapshotChanged {
			return
		}
		var args [][]byte
		var fn uint16
		if err := rlp.Decode(bytes.NewReader(input), &args); err == nil && len(args) != 0 {
			_ = rlp.DecodeBytes(args[0], &fn)
		}
		hawkingaudit.Record(state, hawkingaudit.Event{
			Kind: "legacy_system_contract_write", Operation: "system_contract", Method: fn, ReadOnly: readOnly,
			Contract: contract.CodeAddr.Hex(), Account: contract.CallerAddress.Hex(), FrameAddress: contract.Address().Hex(),
			BalanceChanges: changes,
		})
	}
}

type constructorValueAudit struct {
	expected *big.Int
	recorded bool
}

func (evm *EVM) auditConstructorValue(contract *Contract) {
	audit := contract.callValueAudit
	if audit == nil || audit.recorded {
		return
	}
	hawkingaudit.RecordOnce(evm.StateDB, hawkingaudit.Event{
		Kind: "wasm_constructor_value_mismatch", Operation: "call_value",
		Contract: contract.Address().Hex(), Amount: contract.value.String(), ExpectedAmount: audit.expected.String(),
	}, &audit.recorded)
}
