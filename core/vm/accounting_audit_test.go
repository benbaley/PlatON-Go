package vm

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/PlatONnetwork/wagon/wasm"
	"github.com/stretchr/testify/require"

	"github.com/PlatONnetwork/PlatON-Go/common"
	"github.com/PlatONnetwork/PlatON-Go/common/hawkingaudit"
	"github.com/PlatONnetwork/PlatON-Go/core/rawdb"
	"github.com/PlatONnetwork/PlatON-Go/core/state"
	"github.com/PlatONnetwork/PlatON-Go/crypto"
	"github.com/PlatONnetwork/PlatON-Go/params"
)

func TestLegacyWasmResourceAuditPreservesHistoricalExecution(t *testing.T) {
	var encoded bytes.Buffer
	sections := []wasm.Section{
		&wasm.SectionTypes{Entries: []wasm.FunctionSig{{Form: wasm.TypeFunc}}},
		&wasm.SectionFunctions{Types: []uint32{0}},
		// Wagon's legacy runtime only populates table entries backed by element segments.
		&wasm.SectionTables{Entries: []wasm.Table{{ElementType: wasm.ElemTypeAnyFunc, Limits: wasm.ResizableLimits{Initial: memoryLimit/4 + 1}}}},
		&wasm.SectionMemories{Entries: []wasm.Memory{{Limits: wasm.ResizableLimits{Initial: 1}}}},
		&wasm.SectionExports{Entries: map[string]wasm.ExportEntry{callEntryName: {FieldStr: callEntryName, Kind: wasm.ExternalFunction}}},
		&wasm.SectionCode{Bodies: []wasm.FunctionBody{{}}},
	}
	require.NoError(t, wasm.EncodeModule(&encoded, &wasm.Module{Sections: sections}))
	code := encoded.Bytes()
	deployInput := append(bytes.Clone(code[:InterpTypeLen]), common.MustRlpEncode([][]byte{
		code, common.MustRlpEncode([]uint64{fnNameHashUint()}),
	})...)
	callInput := common.MustRlpEncode([]uint64{1})
	var baselineRoot common.Hash
	var baselineGas [2]uint64
	for _, enabled := range []string{"", "1"} {
		t.Setenv(hawkingWasmAuditEnv, enabled)
		db, err := state.New(common.Hash{}, state.NewDatabase(rawdb.NewMemoryDatabase()), nil)
		require.NoError(t, err)
		db.StartAccountingAudit(1)
		config := &params.ChainConfig{GenesisVersion: params.FORKVERSION_1_5_0, HawkingBlock: big.NewInt(2)}
		ctx := BlockContext{
			BlockNumber: big.NewInt(1),
			CanTransfer: func(db StateDB, addr common.Address, amount *big.Int) bool {
				return db.GetBalance(addr).Cmp(amount) >= 0
			},
			Transfer: func(db StateDB, from, to common.Address, amount *big.Int) {
				db.SubBalance(from, amount)
				db.AddBalance(to, amount)
			},
		}
		evm := NewEVM(ctx, TxContext{}, nil, db, config, Config{WasmType: Wagon})
		deployer := AccountRef(common.Address{0x83})
		deployTx, callTx := common.Hash{1}, common.Hash{2}
		db.SetTxContext(deployTx, 0)
		_, address, createGas, err := evm.Create(deployer, deployInput, 1_000_000, common.Big0)
		require.NoError(t, err)
		require.Equal(t, code, db.GetCode(address))

		db.SetTxContext(callTx, 1)
		_, callGas, err := evm.Call(deployer, address, callInput, 1_000_000, common.Big0)
		require.NoError(t, err)
		// A nested success from a later reverted frame must not be reported.
		snapshot := db.Snapshot()
		db.SetTxContext(common.Hash{3}, 2)
		_, _, err = evm.Call(deployer, address, callInput, 1_000_000, common.Big0)
		require.NoError(t, err)
		db.RevertToSnapshot(snapshot)

		observations := db.AccountingAuditObservations(1)
		if enabled == "" {
			require.Empty(t, observations)
			baselineRoot = db.IntermediateRoot(true)
			baselineGas = [2]uint64{createGas, callGas}
			continue
		}
		require.Equal(t, baselineRoot, db.IntermediateRoot(true))
		require.Equal(t, baselineGas, [2]uint64{createGas, callGas})
		require.Len(t, observations, 2)
		for index, op := range []string{"deploy", "call"} {
			event := observations[index].Event
			require.Equal(t, hawkingaudit.LegacyWASMResourceLimit, event.Kind)
			require.Equal(t, op, event.Operation)
			require.Equal(t, address.Hex(), event.Contract)
			require.Equal(t, crypto.Keccak256Hash(code).Hex(), event.CodeHash)
			require.Contains(t, event.Reason, "WASM initial table")
		}
		require.Equal(t, deployTx, observations[0].TxHash)
		require.Equal(t, callTx, observations[1].TxHash)

		ctx.BlockNumber = big.NewInt(2)
		db.SetTxContext(common.Hash{4}, 3)
		active := NewEVM(ctx, TxContext{}, nil, db, config, Config{WasmType: Wagon})
		_, _, err = active.Call(deployer, address, callInput, 1_000_000, common.Big0)
		require.ErrorContains(t, err, "WASM module resource limit exceeded")
		require.Len(t, db.AccountingAuditObservations(1), 2)
	}
}

func TestAccountingAuditMeasuresSystemContractWrite(t *testing.T) {
	db, err := state.New(common.Hash{}, state.NewDatabase(rawdb.NewMemoryDatabase()), nil)
	if err != nil {
		t.Fatal(err)
	}
	db.StartAccountingAudit(1)
	evm := &EVM{StateDB: db}
	from := common.HexToAddress("0x10")
	to := common.HexToAddress("0x20")
	system := common.HexToAddress("0x30")
	contract := NewContract(AccountRef(from), AccountRef(system), new(big.Int), 0)
	contract.CodeAddr = &system
	db.AddBalance(from, big.NewInt(10))

	evm.startLegacySystemContractAudit(contract, nil, true)()
	if got := db.AccountingAuditObservations(1); len(got) != 0 {
		t.Fatalf("no-op recorded: %+v", got)
	}
	snapshot := db.Snapshot()
	finish := evm.startLegacySystemContractAudit(contract, nil, true)
	db.SubBalance(from, big.NewInt(4))
	db.AddBalance(to, big.NewInt(4))
	finish()
	observations := db.AccountingAuditObservations(1)
	if len(observations) != 1 {
		t.Fatalf("observations: %+v", observations)
	}
	event := observations[0].Event
	if len(event.BalanceChanges) != 2 || event.BalanceChanges[0].Delta != "-4" || event.BalanceChanges[1].Delta != "4" {
		t.Fatalf("observed balances: %+v", event.BalanceChanges)
	}
	db.RevertToSnapshot(snapshot)
	if got := db.AccountingAuditObservations(1); len(got) != 0 {
		t.Fatalf("reverted write recorded: %+v", got)
	}
}

func TestAccountingAuditInheritsConstructorValueAndRetriesAfterRevert(t *testing.T) {
	db, err := state.New(common.Hash{}, state.NewDatabase(rawdb.NewMemoryDatabase()), nil)
	if err != nil {
		t.Fatal(err)
	}
	db.StartAccountingAudit(1)
	evm := &EVM{StateDB: db}
	address := AccountRef(common.Address{2})
	constructor := NewContract(AccountRef(common.Address{1}), address, big.NewInt(9), 0)
	constructor.callValueAudit = &constructorValueAudit{expected: big.NewInt(3)}
	child := NewContract(constructor, address, nil, 0).AsDelegate()
	grandchild := NewContract(child, address, nil, 0).AsDelegate()

	snapshot := db.Snapshot()
	evm.auditConstructorValue(grandchild)
	if got := db.AccountingAuditObservations(1); len(got) != 1 {
		t.Fatalf("delegated read should be recorded, got %+v", got)
	}
	db.RevertToSnapshot(snapshot)
	if got := db.AccountingAuditObservations(1); len(got) != 0 {
		t.Fatalf("reverted read was recorded: %+v", got)
	}

	evm.auditConstructorValue(child)
	evm.auditConstructorValue(constructor)
	evm.auditConstructorValue(grandchild)
	observations := db.AccountingAuditObservations(1)
	if len(observations) != 1 {
		t.Fatalf("reads sharing the constructor should produce one record, got %+v", observations)
	}
	event := observations[0].Event
	if event.Kind != "wasm_constructor_value_mismatch" || event.Amount != "9" ||
		event.ExpectedAmount != "3" || event.Contract != address.Address().Hex() {
		t.Fatalf("unexpected constructor value observation: %+v", event)
	}
}
