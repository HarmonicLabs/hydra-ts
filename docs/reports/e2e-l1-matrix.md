# E2E L1 matrix report

- schema: hydra-ts/e2e-l1-matrix/1
- protocol: hydra-node 2.5.0
- generated: 2027-01-02T18:32:26.784Z
- mode: simulated
- summary: 4/4 backends ok, 4 finalized

| backend | kind | transport | target | probe | headId | snapshots | restart | HeadIsFinalized |
|---|---|---|---|---|---|---|---|---|
| direct-cardano-node | direct | simulated | simulated://cardano-node | simulated:ok | 86af6312f2c683f8d84a46e789c9a848523b1dc70520ba1ef0cbae38 | 1,2,3,4,5,6 | match | true |
| direct-dingo | direct | simulated | simulated://dingo | simulated:ok | 85e3d8539511cf07c01b704c85c180180801d84300f4c10210f61289 | 1,2,3,4,5,6 | match | true |
| direct-gerolamo | direct | simulated | simulated://gerolamo | simulated:ok | cf9964eae79ebd81bb84a23c39bf0dac7bd6ede2718ddf21162ca6a5 | 1,2,3,4,5,6 | match | true |
| blockfrost-ryo | blockfrost | simulated | simulated://ryo | simulated:ok | 8febadb4a9f8b2afdb6420ca06b8db0f86dcd7e4e6a4b5d55afacb6a | 1,2,3,4,5,6 | match | true |

## direct-cardano-node
- headId: 86af6312f2c683f8d84a46e789c9a848523b1dc70520ba1ef0cbae38
- headSeed: 2234326632316235376165363431663833643461316263363234393138356161326164363038633734653730663035376230333832613263323165383835633431233122
- steps: open(Open,sn=0,v=0) -> commit(Open,sn=0,v=0) -> snapshot(Open,sn=1,v=1) -> increment(Open,sn=1,v=1) -> l2-tx(Open,sn=2,v=1) -> snapshot(Open,sn=2,v=1) -> deposit(Open,sn=2,v=1) -> snapshot(Open,sn=3,v=2) -> increment(Open,sn=3,v=2) -> restart(Open,sn=3,v=2) -> decommit(Open,sn=4,v=2) -> decrement(Open,sn=4,v=3) -> deposit(Open,sn=4,v=3) -> snapshot(Open,sn=5,v=4) -> increment(Open,sn=5,v=4) -> l2-tx(Open,sn=5,v=4) -> snapshot(Open,sn=5,v=4) -> close(Closed,sn=6,v=4) -> contest(Closed,sn=6,v=4) -> ready-to-fanout(Closed,sn=6,v=4) -> fanout(Finalized,sn=6,v=0) -> settled(Finalized,sn=6,v=0)
- restart: party-b node=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 replayedEvents=33 stateMatch=true
- node party-a: nodeId=5d7651046e2da57a508366064e73a6614c8443a514e24fce5c1bbfeab421fc4b onChainId=8b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb442419331569313 final=Finalized head=86af6312f2c683f8d84a46e789c9a848523b1dc70520ba1ef0cbae38 HeadIsFinalized=true
- node party-b: nodeId=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 onChainId=257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec final=Finalized head=86af6312f2c683f8d84a46e789c9a848523b1dc70520ba1ef0cbae38 HeadIsFinalized=true
- api outputs: NodeSynced, HeadIsOpen, CommitRecorded, DepositActivated, SnapshotConfirmed, CommitApproved, CommitFinalized, TxValid, DecommitRequested, DecommitApproved, DecommitFinalized, HeadIsClosed, HeadIsContested, ReadyToFanout, HeadIsFinalized

## direct-dingo
- headId: 85e3d8539511cf07c01b704c85c180180801d84300f4c10210f61289
- headSeed: 2263303162336562623731333130633536323064363862613833643563303432613631343465313933643731303761396435383137346338376338393231666665233122
- steps: open(Open,sn=0,v=0) -> commit(Open,sn=0,v=0) -> snapshot(Open,sn=1,v=1) -> increment(Open,sn=1,v=1) -> l2-tx(Open,sn=2,v=1) -> snapshot(Open,sn=2,v=1) -> deposit(Open,sn=2,v=1) -> snapshot(Open,sn=3,v=2) -> increment(Open,sn=3,v=2) -> restart(Open,sn=3,v=2) -> decommit(Open,sn=4,v=2) -> decrement(Open,sn=4,v=3) -> deposit(Open,sn=4,v=3) -> snapshot(Open,sn=5,v=4) -> increment(Open,sn=5,v=4) -> l2-tx(Open,sn=5,v=4) -> snapshot(Open,sn=5,v=4) -> close(Closed,sn=6,v=4) -> contest(Closed,sn=6,v=4) -> ready-to-fanout(Closed,sn=6,v=4) -> fanout(Finalized,sn=6,v=0) -> settled(Finalized,sn=6,v=0)
- restart: party-b node=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 replayedEvents=33 stateMatch=true
- node party-a: nodeId=5d7651046e2da57a508366064e73a6614c8443a514e24fce5c1bbfeab421fc4b onChainId=8b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb442419331569313 final=Finalized head=85e3d8539511cf07c01b704c85c180180801d84300f4c10210f61289 HeadIsFinalized=true
- node party-b: nodeId=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 onChainId=257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec final=Finalized head=85e3d8539511cf07c01b704c85c180180801d84300f4c10210f61289 HeadIsFinalized=true
- api outputs: NodeSynced, HeadIsOpen, CommitRecorded, DepositActivated, SnapshotConfirmed, CommitApproved, CommitFinalized, TxValid, DecommitRequested, DecommitApproved, DecommitFinalized, HeadIsClosed, HeadIsContested, ReadyToFanout, HeadIsFinalized

## direct-gerolamo
- headId: cf9964eae79ebd81bb84a23c39bf0dac7bd6ede2718ddf21162ca6a5
- headSeed: 2261393866336561346431336664396637633961626564363934616336623262303361353137326339353131653764333164616565393934326533323634393466233122
- steps: open(Open,sn=0,v=0) -> commit(Open,sn=0,v=0) -> snapshot(Open,sn=1,v=1) -> increment(Open,sn=1,v=1) -> l2-tx(Open,sn=2,v=1) -> snapshot(Open,sn=2,v=1) -> deposit(Open,sn=2,v=1) -> snapshot(Open,sn=3,v=2) -> increment(Open,sn=3,v=2) -> restart(Open,sn=3,v=2) -> decommit(Open,sn=4,v=2) -> decrement(Open,sn=4,v=3) -> deposit(Open,sn=4,v=3) -> snapshot(Open,sn=5,v=4) -> increment(Open,sn=5,v=4) -> l2-tx(Open,sn=5,v=4) -> snapshot(Open,sn=5,v=4) -> close(Closed,sn=6,v=4) -> contest(Closed,sn=6,v=4) -> ready-to-fanout(Closed,sn=6,v=4) -> fanout(Finalized,sn=6,v=0) -> settled(Finalized,sn=6,v=0)
- restart: party-b node=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 replayedEvents=33 stateMatch=true
- node party-a: nodeId=5d7651046e2da57a508366064e73a6614c8443a514e24fce5c1bbfeab421fc4b onChainId=8b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb442419331569313 final=Finalized head=cf9964eae79ebd81bb84a23c39bf0dac7bd6ede2718ddf21162ca6a5 HeadIsFinalized=true
- node party-b: nodeId=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 onChainId=257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec final=Finalized head=cf9964eae79ebd81bb84a23c39bf0dac7bd6ede2718ddf21162ca6a5 HeadIsFinalized=true
- api outputs: NodeSynced, HeadIsOpen, CommitRecorded, DepositActivated, SnapshotConfirmed, CommitApproved, CommitFinalized, TxValid, DecommitRequested, DecommitApproved, DecommitFinalized, HeadIsClosed, HeadIsContested, ReadyToFanout, HeadIsFinalized

## blockfrost-ryo
- headId: 8febadb4a9f8b2afdb6420ca06b8db0f86dcd7e4e6a4b5d55afacb6a
- headSeed: 2263656463306161363366386462316638663966326239323966643965363162656636613130656132313835386465356333663039633933633233336631363033233122
- steps: open(Open,sn=0,v=0) -> commit(Open,sn=0,v=0) -> snapshot(Open,sn=1,v=1) -> increment(Open,sn=1,v=1) -> l2-tx(Open,sn=2,v=1) -> snapshot(Open,sn=2,v=1) -> deposit(Open,sn=2,v=1) -> snapshot(Open,sn=3,v=2) -> increment(Open,sn=3,v=2) -> restart(Open,sn=3,v=2) -> decommit(Open,sn=4,v=2) -> decrement(Open,sn=4,v=3) -> deposit(Open,sn=4,v=3) -> snapshot(Open,sn=5,v=4) -> increment(Open,sn=5,v=4) -> l2-tx(Open,sn=5,v=4) -> snapshot(Open,sn=5,v=4) -> close(Closed,sn=6,v=4) -> contest(Closed,sn=6,v=4) -> ready-to-fanout(Closed,sn=6,v=4) -> fanout(Finalized,sn=6,v=0) -> settled(Finalized,sn=6,v=0)
- restart: party-b node=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 replayedEvents=33 stateMatch=true
- node party-a: nodeId=5d7651046e2da57a508366064e73a6614c8443a514e24fce5c1bbfeab421fc4b onChainId=8b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb442419331569313 final=Finalized head=8febadb4a9f8b2afdb6420ca06b8db0f86dcd7e4e6a4b5d55afacb6a HeadIsFinalized=true
- node party-b: nodeId=0edd10f488c2ca87c475d77b58da6755899ad774ff947eb6be2cf4bbf16d8201 onChainId=257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec final=Finalized head=8febadb4a9f8b2afdb6420ca06b8db0f86dcd7e4e6a4b5d55afacb6a HeadIsFinalized=true
- api outputs: NodeSynced, HeadIsOpen, CommitRecorded, DepositActivated, SnapshotConfirmed, CommitApproved, CommitFinalized, TxValid, DecommitRequested, DecommitApproved, DecommitFinalized, HeadIsClosed, HeadIsContested, ReadyToFanout, HeadIsFinalized

