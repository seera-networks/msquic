/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    Unit tests for connection path management.

--*/

#include "main.h"
#ifdef QUIC_CLOG
#include "PathTest.cpp.clog.h"
#endif

//
// Destination CIDs hang off a QUIC_PATHID on this fork rather than off the
// connection, and a path needs one before it can be promoted (QuicPathSetActive
// resets that path ID's congestion control). So the fixture carries a mock path
// id: every path points at it, its reference count is parked high enough that
// the releases in QuicPathRemove cannot free it, and the CIDs a test adds go on
// its list.
//
class PathTest : public ::testing::Test {
protected:
    QUIC_CONNECTION Connection{};
    QUIC_PATHID PathID{};
    QUIC_CID_SLIST_ENTRY* SourceCid{nullptr};
    QUIC_CID_LIST_ENTRY* EmptyCid{nullptr};

    void SetUp() override
    {
        Connection.Settings.MinimumMtu = 1280;
        Connection.Settings.InitialRttMs = 333;
        Connection.Settings.EcnEnabled = TRUE;
        Connection.Settings.QTIPEnabled = FALSE;
        Connection.Settings.CongestionControlAlgorithm = QUIC_CONGESTION_CONTROL_ALGORITHM_CUBIC;
        Connection.Settings.InitialWindowPackets = 10;
        Connection.Settings.SendIdleTimeoutMs = 1000;

        PathID.Connection = &Connection;
        PathID.RefCount = 1000;
#if DEBUG
        for (uint32_t i = 0; i < QUIC_PATHID_REF_COUNT; ++i) {
            PathID.RefTypeCount[i] = 1000;
        }
#endif
        CxPlatListInitializeHead(&PathID.DestCids);

        //
        // A path can only send with a source CID on its path id and a
        // destination CID of its own -- QuicPacketBuilderInitialize refuses
        // otherwise, and QuicPathCanSend says the same. The mock carries one
        // of each so that a path in this fixture is sendable by default, and a
        // test that wants the opposite takes one away.
        //
        // Allocated rather than embedded: a CID entry ends in a zero-length
        // array, which MSVC refuses as a member ("illegal zero-sized array"),
        // and QuicCidNewNullSource allocates exactly this for a zero-length
        // source CID.
        //
        SourceCid = QuicCidNewNullSource(&PathID);
        ASSERT_NE(nullptr, SourceCid);
        PathID.SourceCids.Next = &SourceCid->Link;

        EmptyCid = QuicCidNewDestination(0, nullptr);
        ASSERT_NE(nullptr, EmptyCid);
    }

    void TearDown() override
    {
        CXPLAT_FREE(EmptyCid, QUIC_POOL_CIDLIST);
        CXPLAT_FREE(SourceCid, QUIC_POOL_CIDSLIST);
    }

    void InitializePaths(uint8_t Count)
    {
        CxPlatZeroMemory(&Connection.Paths, sizeof(Connection.Paths));
        Connection.Paths.Count = Count;
        Connection.Paths.NextPathId = Count;
        for (uint8_t i = 0; i < Count; ++i) {
            Connection.Paths.Paths[i].ID = i;
            Connection.Paths.Paths[i].InUse = TRUE;
            Connection.Paths.Paths[i].PathID = &PathID;
        }
        Connection.Paths.Paths[0].IsActive = TRUE;
        Connection.Paths.PendingActivePathId = Connection.Paths.Paths[0].ID;
        PathID.Path = &Connection.Paths.Paths[0];

        //
        // Sendable by default, for the reason the source CID above gives.
        //
        for (uint8_t i = 0; i < Count; ++i) {
            Connection.Paths.Paths[i].DestCid = EmptyCid;
        }

        //
        // Promoting a path resets its path id's congestion control, so the mock
        // needs a real one. Cubic's initializer reads the path's MTU, which is
        // why the paths get one above the minimum here.
        //
        for (uint8_t i = 0; i < Count; ++i) {
            Connection.Paths.Paths[i].Mtu = Connection.Settings.MinimumMtu;
        }
        CubicCongestionControlInitialize(&PathID.CongestionControl, &Connection.Settings);
    }

    void AddDestCid(
        QUIC_CID_LIST_ENTRY& Cid,
        bool UsedLocally = false,
        uint32_t AssignedPathId = UINT32_MAX)
    {
        Cid.CID.UsedLocally = UsedLocally ? TRUE : FALSE;
#if DEBUG
        Cid.AssignedPathId = AssignedPathId;
#else
        UNREFERENCED_PARAMETER(AssignedPathId);
#endif
        CxPlatListInsertTail(&PathID.DestCids, &Cid.Link);
    }
};

TEST_F(PathTest, Initialize)
{
    Connection.Settings.MinimumMtu = 1400;
    Connection.Settings.InitialRttMs = 25;

    QuicPathSetInitialize(&Connection.Paths, &Connection);

    ASSERT_EQ(1, Connection.Paths.Count);
    ASSERT_EQ(1U, Connection.Paths.NextPathId);
    ASSERT_EQ(0U, Connection.Paths.PendingActivePathId);

    const QUIC_PATH* Path = QuicPathGetActive(&Connection.Paths);
    ASSERT_EQ(&Connection.Paths.Paths[0], Path);
    ASSERT_EQ(0U, Path->ID);
    ASSERT_TRUE(Path->InUse);
    ASSERT_TRUE(Path->IsActive);
    ASSERT_EQ(1400, Path->Mtu);
    ASSERT_EQ(25000U, Path->SmoothedRtt);
    ASSERT_EQ(12500U, Path->RttVariance);
    ASSERT_EQ(UINT32_MAX, Path->MinRtt);
    ASSERT_EQ(ECN_VALIDATION_TESTING, Path->EcnValidationState);
}

TEST_F(PathTest, GetPathById)
{
    InitializePaths(3);
    Connection.Paths.Paths[0].ID = 10;
    Connection.Paths.Paths[1].ID = 20;
    Connection.Paths.Paths[2].ID = 30;
    Connection.Paths.PendingActivePathId = 10;

    ASSERT_EQ(&Connection.Paths.Paths[0], QuicConnGetPathByID(&Connection, 10));
    ASSERT_EQ(&Connection.Paths.Paths[1], QuicConnGetPathByID(&Connection, 20));
    ASSERT_EQ(&Connection.Paths.Paths[2], QuicConnGetPathByID(&Connection, 30));
    ASSERT_EQ(nullptr, QuicConnGetPathByID(&Connection, 40));
}

TEST_F(PathTest, MatchPacket)
{
    QUIC_PATH Path{};
    ASSERT_TRUE(
        QuicAddrFromString(
            "192.0.2.1", 1000, &Path.Route.LocalAddress));
    ASSERT_TRUE(
        QuicAddrFromString(
            "198.51.100.1", 2000, &Path.Route.RemoteAddress));

    CXPLAT_ROUTE PacketRoute{};
    PacketRoute.LocalAddress = Path.Route.LocalAddress;
    PacketRoute.RemoteAddress = Path.Route.RemoteAddress;
    QUIC_RX_PACKET Packet{};
    Packet._.Route = &PacketRoute;

    ASSERT_TRUE(QuicPathMatchPacket(&Path, &Packet));

    ASSERT_TRUE(
        QuicAddrFromString(
            "192.0.2.2", 1000, &PacketRoute.LocalAddress));
    ASSERT_FALSE(QuicPathMatchPacket(&Path, &Packet));
    PacketRoute.LocalAddress = Path.Route.LocalAddress;

    ASSERT_TRUE(
        QuicAddrFromString(
            "198.51.100.2", 2000, &PacketRoute.RemoteAddress));
    ASSERT_FALSE(QuicPathMatchPacket(&Path, &Packet));
}

TEST_F(PathTest, RemoveFromMiddle)
{
    InitializePaths(4);

    ASSERT_TRUE(QuicPathRemove(&Connection, &Connection.Paths.Paths[2]));

    ASSERT_EQ(3, Connection.Paths.Count);
    ASSERT_EQ(0U, Connection.Paths.Paths[0].ID);
    ASSERT_EQ(1U, Connection.Paths.Paths[1].ID);
    ASSERT_EQ(3U, Connection.Paths.Paths[2].ID);
    ASSERT_FALSE(Connection.Paths.Paths[3].InUse);
}

TEST_F(PathTest, RemoveFromFront)
{
    InitializePaths(4);
    for (uint8_t i = 0; i < Connection.Paths.Count; ++i) {
        Connection.Paths.Paths[i].DestCid = EmptyCid;
        ASSERT_TRUE(
            QuicAddrFromString(
                "198.51.100.1",
                static_cast<uint16_t>(2000 + i),
                &Connection.Paths.Paths[i].Route.RemoteAddress));
    }
    Connection.Paths.Paths[2].IsPeerValidated = TRUE;

    ASSERT_TRUE(QuicPathRemove(&Connection, &Connection.Paths.Paths[0]));

    ASSERT_EQ(3, Connection.Paths.Count);
    ASSERT_EQ(2U, Connection.Paths.Paths[0].ID);
    ASSERT_TRUE(Connection.Paths.Paths[0].IsActive);
    ASSERT_EQ(1U, Connection.Paths.Paths[1].ID);
    ASSERT_EQ(3U, Connection.Paths.Paths[2].ID);
    ASSERT_EQ(2U, Connection.Paths.PendingActivePathId);
    ASSERT_FALSE(Connection.Paths.Paths[3].InUse);
}

//
// #255: removing the active path when the only other path cannot take over has
// to leave the array alone, the way the last-path case does. Shifting the
// unusable path into slot 0 leaves it neither active nor closing, which is the
// one thing QuicPathGetActive asserts cannot happen off multipath -- and that
// is what crashed ParameterValidation.ValidateConnectionParam on the QTIP legs,
// where an application path added mid-handshake sat in slot 1 while route
// resolution failed on slot 0.
//
// Both tests close the connection first so that QuicPathRemove's own
// QuicConnCloseLocally is skipped: closing needs a worker and a send path,
// which a bare QUIC_CONNECTION on the stack does not have. The early return
// being tested happens either way.
//
TEST_F(PathTest, RemoveFromFrontKeepsTheSlotWhenTheOtherPathHasNoPathId)
{
    InitializePaths(2);
    Connection.State.ClosedLocally = TRUE;

    //
    // A path added before the handshake completes is left pending: no binding,
    // no path id, not active. There is nothing to promote it with.
    //
    Connection.Paths.Paths[1].PathID = nullptr;

    ASSERT_FALSE(QuicPathRemove(&Connection, &Connection.Paths.Paths[0]));

    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(0U, Connection.Paths.Paths[0].ID);
    ASSERT_TRUE(Connection.Paths.Paths[0].InUse);
    ASSERT_TRUE(Connection.Paths.Paths[0].IsActive);
    ASSERT_EQ(&Connection.Paths.Paths[0], QuicPathGetActive(&Connection.Paths));
    ASSERT_EQ(1U, Connection.Paths.Paths[1].ID);
    ASSERT_TRUE(Connection.Paths.Paths[1].InUse);
    ASSERT_EQ(0U, Connection.Paths.PendingActivePathId);
}

TEST_F(PathTest, RemoveFromFrontKeepsTheSlotWhenTheOtherPathHasNoCid)
{
    InitializePaths(2);
    Connection.State.ClosedLocally = TRUE;

    //
    // The other way the fallback scan comes up empty: the candidate's
    // destination CID was retired and its path id has no replacement to give.
    //
    const uint8_t RetiredCidData[] = {1};
    QUIC_CID_LIST_ENTRY* RetiredCid =
        QuicCidNewDestination(sizeof(RetiredCidData), RetiredCidData);
    ASSERT_NE(nullptr, RetiredCid);
    AddDestCid(*RetiredCid, true, Connection.Paths.Paths[1].ID);
    RetiredCid->CID.Retired = TRUE;
    Connection.Paths.Paths[1].DestCid = RetiredCid;

    ASSERT_FALSE(QuicPathRemove(&Connection, &Connection.Paths.Paths[0]));

    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(0U, Connection.Paths.Paths[0].ID);
    ASSERT_TRUE(Connection.Paths.Paths[0].IsActive);
    ASSERT_EQ(&Connection.Paths.Paths[0], QuicPathGetActive(&Connection.Paths));
    ASSERT_EQ(1U, Connection.Paths.Paths[1].ID);

    CxPlatListEntryRemove(&RetiredCid->Link);
    CXPLAT_FREE(RetiredCid, QUIC_POOL_CIDLIST);
}

//
// And the third: a candidate with a path id but no destination CID at all.
// QuicPathUpdateDestCid answers TRUE for one -- the #196 "the peer has not
// issued CIDs for this path id yet" case, which is about not removing the path
// rather than about promoting it -- so the scan used to pick it, and
// QuicPathSetActive ends in CXPLAT_DBG_ASSERT(DestCid != NULL).
//
TEST_F(PathTest, RemoveFromFrontKeepsTheSlotWhenTheOtherPathHasNoDestCid)
{
    InitializePaths(2);
    Connection.State.ClosedLocally = TRUE;

    Connection.Paths.Paths[1].DestCid = nullptr;

    ASSERT_FALSE(QuicPathRemove(&Connection, &Connection.Paths.Paths[0]));

    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(0U, Connection.Paths.Paths[0].ID);
    ASSERT_TRUE(Connection.Paths.Paths[0].IsActive);
    ASSERT_EQ(&Connection.Paths.Paths[0], QuicPathGetActive(&Connection.Paths));
    ASSERT_EQ(1U, Connection.Paths.Paths[1].ID);
    ASSERT_EQ(0U, Connection.Paths.PendingActivePathId);
}

TEST_F(PathTest, RemoveWhileIteratingBackward)
{
    InitializePaths(4);

    //
    // Iterate backward when removing path to not invalidate the array.
    //
    for (int i = Connection.Paths.Count - 1; i > 0; --i) {
        QUIC_PATH* Path = &Connection.Paths.Paths[i];
        if (Path->ID == 1 || Path->ID == 2) {
            ASSERT_TRUE(QuicPathRemove(&Connection, Path));
        }
    }

    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(0U, Connection.Paths.Paths[0].ID);
    ASSERT_EQ(3U, Connection.Paths.Paths[1].ID);
    ASSERT_FALSE(Connection.Paths.Paths[2].InUse);
}

//
// Upstream's five GetPathForPacket cases are not carried over. Its version of
// that function matches a packet on addresses alone and takes bindings from the
// active path; here a packet also carries a path id, the path id set has to hand
// one out, and a new path takes its binding from the connection's bound address
// list -- none of which a bare QUIC_CONNECTION on the stack provides. Covering
// it wants a fixture that builds a path id set and a binding, which is its own
// piece of work.
//
//
// #228: a path declared backup is still somewhere for the connection to go.
// The two callers of this -- loss detection giving up on a path and a path
// validation that timed out -- close the connection when it answers FALSE, so
// counting only active paths took the connection down with the one path an
// application had deliberately left active.
//
TEST_F(PathTest, HasOtherUsablePathCountsABackup)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;

    //
    // The shape an application that wants one stable path ends up in: one
    // active path carrying traffic, and the rest declared backup.
    //
    Connection.Paths.Paths[1].IsActive = FALSE;

    ASSERT_TRUE(QuicConnHasOtherUsablePath(&Connection, &Connection.Paths.Paths[0]));
}

//
// The other half of usable: the send path has to accept it. Each of these is a
// path QuicPacketBuilderInitialize would refuse -- counting one would abandon
// the dead path and leave nothing to carry the PATH_ABANDON frame.
//
TEST_F(PathTest, HasOtherUsablePathRejectsWhatCannotSend)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;
    Connection.Paths.Paths[1].IsActive = FALSE;

    QUIC_PATH* Excluded = &Connection.Paths.Paths[0];
    QUIC_PATH* Other = &Connection.Paths.Paths[1];

    Other->PathID = nullptr;
    ASSERT_FALSE(QuicConnHasOtherUsablePath(&Connection, Excluded));
    Other->PathID = &PathID;

    Other->DestCid = nullptr;
    ASSERT_FALSE(QuicConnHasOtherUsablePath(&Connection, Excluded));
    Other->DestCid = EmptyCid;

    PathID.SourceCids.Next = nullptr;
    ASSERT_FALSE(QuicConnHasOtherUsablePath(&Connection, Excluded));
    PathID.SourceCids.Next = &SourceCid->Link;

    Other->LocalClose = TRUE;
    ASSERT_FALSE(QuicConnHasOtherUsablePath(&Connection, Excluded));
    Other->LocalClose = FALSE;

    Other->RemoteClose = TRUE;
    ASSERT_FALSE(QuicConnHasOtherUsablePath(&Connection, Excluded));
    Other->RemoteClose = FALSE;

    //
    // And with none of those taken away, it is usable -- so each assertion
    // above failed for the reason it names.
    //
    ASSERT_TRUE(QuicConnHasOtherUsablePath(&Connection, Excluded));
}

//
// Off multipath there is nowhere else by definition: QuicConnChoosePath
// returns slot 0 whatever the other paths say, so neither caller may abandon.
//
TEST_F(PathTest, HasOtherUsablePathNeedsMultipath)
{
    InitializePaths(2);
    Connection.Paths.Paths[1].IsActive = TRUE;

    Connection.State.MultipathNegotiated = FALSE;
    Connection.State.HandshakeConfirmed = TRUE;
    ASSERT_FALSE(QuicConnHasOtherUsablePath(&Connection, &Connection.Paths.Paths[0]));

    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = FALSE;
    ASSERT_FALSE(QuicConnHasOtherUsablePath(&Connection, &Connection.Paths.Paths[0]));

    Connection.State.HandshakeConfirmed = TRUE;
    ASSERT_TRUE(QuicConnHasOtherUsablePath(&Connection, &Connection.Paths.Paths[0]));
}

//
// Two paths on one path ID is what a NAT rebinding looks like while it is being
// validated: QuicConnGetPathForPacket makes a second QUIC_PATH for the same
// path ID when a packet arrives from the same addresses on a different remote
// port, so the established path carries the connection while the new one is
// probed.
//
// #262 is what happened when the probe failed. The connection had somewhere
// else to send -- the path the rebinding was of -- and that was taken as
// permission to abandon the path ID, taking the live path with it. The two
// questions part company exactly here.
//
TEST_F(PathTest, HasOtherUsablePathOnPathIdSeparatesTheTwoQuestions)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;
    Connection.Paths.Paths[1].IsActive = FALSE;

    QUIC_PATH* Rebind = &Connection.Paths.Paths[1];

    //
    // Sharing the path ID with slot 0: the rebinding is of that path, so
    // failing it must leave the path ID alone.
    //
    ASSERT_TRUE(QuicConnHasOtherUsablePath(&Connection, Rebind));
    ASSERT_TRUE(QuicConnHasOtherUsablePathOnPathID(&Connection, Rebind));

    //
    // A path ID of its own: there is still somewhere else to send, but nothing
    // on this path ID, so abandoning it takes only this path.
    //
    QUIC_PATHID OtherPathID{};
    OtherPathID.Connection = &Connection;
    OtherPathID.RefCount = 1000;
    Rebind->PathID = &OtherPathID;
    ASSERT_TRUE(QuicConnHasOtherUsablePath(&Connection, Rebind));
    ASSERT_FALSE(QuicConnHasOtherUsablePathOnPathID(&Connection, Rebind));

    //
    // And no path ID at all is not a path ID to keep anything for.
    //
    Rebind->PathID = nullptr;
    ASSERT_FALSE(QuicConnHasOtherUsablePathOnPathID(&Connection, Rebind));
}

//
// The same second half as the sibling: a path the send path would turn away is
// not a path the path ID can carry on with, so the path ID is abandoned and
// this path goes with it.
//
TEST_F(PathTest, HasOtherUsablePathOnPathIdRejectsWhatCannotSend)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;
    Connection.Paths.Paths[1].IsActive = FALSE;

    QUIC_PATH* Rebind = &Connection.Paths.Paths[1];
    QUIC_PATH* Rebound = &Connection.Paths.Paths[0];

    Rebound->DestCid = nullptr;
    ASSERT_FALSE(QuicConnHasOtherUsablePathOnPathID(&Connection, Rebind));
    Rebound->DestCid = EmptyCid;

    Rebound->LocalClose = TRUE;
    ASSERT_FALSE(QuicConnHasOtherUsablePathOnPathID(&Connection, Rebind));
    Rebound->LocalClose = FALSE;

    Rebound->RemoteClose = TRUE;
    ASSERT_FALSE(QuicConnHasOtherUsablePathOnPathID(&Connection, Rebind));
    Rebound->RemoteClose = FALSE;

    //
    // With none of those taken away it is usable, so each assertion above
    // failed for the reason it names.
    //
    ASSERT_TRUE(QuicConnHasOtherUsablePathOnPathID(&Connection, Rebind));
}

//
// Removing one of the two paths on a path ID has to leave PathID->Path on the
// one that is left. The shift fix-up in QuicPathRemove repoints only the path
// IDs of paths that moved, which is enough while each path has a path ID of its
// own; a path ID shared with a path in front of the removed slot moves nothing,
// and the pointer was left on a slot that is no longer in use. Congestion
// control reads state through it, and QuicPathIDAbandonLocally closes the path
// it names (#262).
//
TEST_F(PathTest, RemoveRepointsASharedPathIdAtTheSurvivingPath)
{
    InitializePaths(3);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;

    //
    // Slot 1 stands for an unrelated path, so the repointing has to match on
    // the path ID rather than take whatever is nearest.
    //
    QUIC_PATHID OtherPathID{};
    OtherPathID.Connection = &Connection;
    OtherPathID.RefCount = 1000;
#if DEBUG
    for (uint32_t i = 0; i < QUIC_PATHID_REF_COUNT; ++i) {
        OtherPathID.RefTypeCount[i] = 1000;
    }
#endif
    CxPlatListInitializeHead(&OtherPathID.DestCids);
    Connection.Paths.Paths[1].PathID = &OtherPathID;

    //
    // The rebinding sits behind the path it rebinds, which is the arrangement
    // the shift cannot fix.
    //
    PathID.Path = &Connection.Paths.Paths[2];

    ASSERT_TRUE(QuicPathRemove(&Connection, &Connection.Paths.Paths[2]));
    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(&Connection.Paths.Paths[0], PathID.Path);
    ASSERT_EQ(&PathID, Connection.Paths.Paths[0].PathID);
    ASSERT_EQ(&OtherPathID, Connection.Paths.Paths[1].PathID);
}

//
// The same thing with the shift actually running, which is the arrangement the
// production comment names: the rebinding sits in front of the path it rebinds,
// so the slots behind it move up and the fix-up repoints their path IDs --
// every one but the shared one, which is left on a slot that now holds an
// unrelated path. Abandoning the path ID would then have closed that one.
//
TEST_F(PathTest, RemoveRepointsASharedPathIdWhenTheSlotsBehindItShift)
{
    InitializePaths(3);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;

    QUIC_PATHID OtherPathID{};
    OtherPathID.Connection = &Connection;
    OtherPathID.RefCount = 1000;
#if DEBUG
    for (uint32_t i = 0; i < QUIC_PATHID_REF_COUNT; ++i) {
        OtherPathID.RefTypeCount[i] = 1000;
    }
#endif
    CxPlatListInitializeHead(&OtherPathID.DestCids);

    //
    // Slot 0 is the path being rebound, slot 1 the rebinding, slot 2 a path of
    // its own -- the one slot 1's removal shifts, and the one the shared path
    // ID would have been left pointing at.
    //
    Connection.Paths.Paths[2].PathID = &OtherPathID;
    PathID.Path = &Connection.Paths.Paths[1];

    ASSERT_TRUE(QuicPathRemove(&Connection, &Connection.Paths.Paths[1]));
    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(&Connection.Paths.Paths[0], PathID.Path);
    ASSERT_EQ(&OtherPathID, Connection.Paths.Paths[1].PathID);
    ASSERT_EQ(&Connection.Paths.Paths[1], OtherPathID.Path);
}

//
// What a connection looks like the instant its only active path is abandoned,
// and the reason the fallback exists: slot 0 cannot send, so returning it
// would put the PATH_ABANDON frame that announces the abandonment -- and every
// packet after it -- on the path being abandoned.
//
TEST_F(PathTest, ChoosePathFallsBackToASendableBackup)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;

    Connection.Paths.Paths[0].LocalClose = TRUE;
    Connection.Paths.Paths[1].IsActive = FALSE;

    ASSERT_EQ(&Connection.Paths.Paths[1], QuicConnChoosePath(&Connection));

    //
    // With nothing sendable at all it still has to answer, and slot 0 is the
    // only answer there is. The promise this function makes is a path, not a
    // working one.
    //
    Connection.Paths.Paths[1].LocalClose = TRUE;
    ASSERT_EQ(&Connection.Paths.Paths[0], QuicConnChoosePath(&Connection));
}

//
// An active path is still preferred over a backup, which is what makes the
// fallback above a fallback rather than a change of policy.
//
TEST_F(PathTest, ChoosePathPrefersAnActivePath)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;

    Connection.Paths.Paths[0].IsActive = FALSE;
    Connection.Paths.Paths[1].IsActive = TRUE;

    //
    // Repeated because the choice among active paths is random: one active
    // path means every draw has to be that path.
    //
    for (uint32_t i = 0; i < 20; ++i) {
        ASSERT_EQ(&Connection.Paths.Paths[1], QuicConnChoosePath(&Connection));
    }
}

//
// #232: the peer's PATH_BACKUP for a path this end has not validated yet is
// recorded on the path ID, and validating the path must not throw it away.
// Before this, QuicPathSetActive wrote TRUE whatever the peer had said, and
// the connection then sent on a path the peer asked it to hold in reserve.
//
TEST_F(PathTest, SetActiveKeepsWhatThePeerCalledBackup)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;

    PathID.Flags.PeerStatusKnown = TRUE;
    PathID.Flags.PeerStatusActive = FALSE;

    ASSERT_FALSE(Connection.Paths.Paths[1].IsActive);
    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);
    ASSERT_FALSE(Connection.Paths.Paths[1].IsActive);

    //
    // And the point of it: an active slot 0 carries everything, rather than
    // the two sharing the traffic at random.
    //
    for (uint32_t i = 0; i < 20; ++i) {
        ASSERT_EQ(&Connection.Paths.Paths[0], QuicConnChoosePath(&Connection));
    }
}

//
// #234: the same for a status this end asked for before anything validated
// the path. The application's answer has to survive the activation as much as
// the peer's does.
//
TEST_F(PathTest, SetActiveKeepsWhatThisEndCalledBackup)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;
    Connection.State.HandshakeConfirmed = TRUE;

    PathID.Flags.LocalStatusKnown = TRUE;
    PathID.Flags.LocalStatusActive = FALSE;

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);
    ASSERT_FALSE(Connection.Paths.Paths[1].IsActive);

    for (uint32_t i = 0; i < 20; ++i) {
        ASSERT_EQ(&Connection.Paths.Paths[0], QuicConnChoosePath(&Connection));
    }
}

//
// Either end asking is enough, and the two do not cancel out: a path this end
// calls available while the peer calls it backup stays held back.
//
TEST_F(PathTest, SetActiveNeedsBothEndsToAgreeToActivate)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;

    PathID.Flags.LocalStatusKnown = TRUE;
    PathID.Flags.LocalStatusActive = TRUE;
    PathID.Flags.PeerStatusKnown = TRUE;
    PathID.Flags.PeerStatusActive = FALSE;

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);
    ASSERT_FALSE(Connection.Paths.Paths[1].IsActive);

    PathID.Flags.PeerStatusActive = TRUE;
    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);
    ASSERT_TRUE(Connection.Paths.Paths[1].IsActive);
}

//
// A peer that has said nothing about a path gets the old behaviour: becoming
// usable makes the path active.
//
TEST_F(PathTest, SetActiveActivatesWhenThePeerHasNotSpoken)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;

    ASSERT_FALSE(PathID.Flags.PeerStatusKnown);
    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);
    ASSERT_TRUE(Connection.Paths.Paths[1].IsActive);
}

//
// As does a peer that called the path available, which is the other half of
// the same race: the status can arrive before the path is validated either
// way round.
//
TEST_F(PathTest, SetActiveActivatesWhatThePeerCalledAvailable)
{
    InitializePaths(2);
    Connection.State.MultipathNegotiated = TRUE;

    PathID.Flags.PeerStatusKnown = TRUE;
    PathID.Flags.PeerStatusActive = TRUE;

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);
    ASSERT_TRUE(Connection.Paths.Paths[1].IsActive);
}

//
// The arrangement a validated NAT port change leaves behind, which is what
// #279 is about: two paths hold one path ID, slot 0 at the address the client
// used to come from and slot 1 at the one it comes from now, and the path ID
// has been pointed at slot 1 by QuicConnGetPathForPacket. Slot 0's address has
// nobody behind it from here on.
//
// Laid out as a helper because every test below starts from it.
//
class RebindPathTest : public PathTest {
protected:
    void InitializeRebind()
    {
        InitializePaths(2);
        Connection.State.MultipathNegotiated = TRUE;
        Connection.State.HandshakeConfirmed = TRUE;

        //
        // Same local address, same peer IP, a different peer port: the shape
        // QuicConnGetPathForPacket calls a rebind.
        //
        for (uint8_t i = 0; i < 2; ++i) {
            ASSERT_TRUE(
                QuicAddrFromString(
                    "192.0.2.1", 1000, &Connection.Paths.Paths[i].Route.LocalAddress));
            ASSERT_TRUE(
                QuicAddrFromString(
                    "198.51.100.1",
                    (uint16_t)(2000 + i),
                    &Connection.Paths.Paths[i].Route.RemoteAddress));
        }

        PathID.Path = &Connection.Paths.Paths[1];
    }
};

//
// #279: the address the rebinding replaces stops being active, so
// QuicConnChoosePath stops dealing half of every flush to a port the NAT has
// already dropped. Before this, the multipath branch of QuicPathSetActive only
// set IsActive on the new path and nothing took the old one down -- loss
// detection saw a healthy path ID, because the half that went to the new
// address was acknowledged, and the eviction in QuicConnGetPathForPacket only
// looks at paths that are already inactive.
//
TEST_F(RebindPathTest, SetActiveSupersedesTheAddressItReplaces)
{
    InitializeRebind();

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);

    ASSERT_TRUE(Connection.Paths.Paths[1].IsActive);
    ASSERT_FALSE(Connection.Paths.Paths[1].Superseded);
    ASSERT_FALSE(Connection.Paths.Paths[0].IsActive);
    ASSERT_TRUE(Connection.Paths.Paths[0].Superseded);

    //
    // The point of it. Repeated because the choice among active paths is
    // random: with the old path still active this came out at about half each.
    //
    for (uint32_t i = 0; i < 20; ++i) {
        ASSERT_EQ(&Connection.Paths.Paths[1], QuicConnChoosePath(&Connection));
    }
}

//
// A path ID the peer asked to keep in reserve is not a reason to keep sending
// to an address with nobody behind it: the status flags answer whether to send
// on the path ID, this answers where the path ID is.
//
TEST_F(RebindPathTest, SetActiveSupersedesEvenWhenTheNewPathIsHeldBack)
{
    InitializeRebind();

    PathID.Flags.PeerStatusKnown = TRUE;
    PathID.Flags.PeerStatusActive = FALSE;

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);

    ASSERT_FALSE(Connection.Paths.Paths[1].IsActive);
    ASSERT_FALSE(Connection.Paths.Paths[0].IsActive);
    ASSERT_TRUE(Connection.Paths.Paths[0].Superseded);

    //
    // And it is not somewhere to go either, which is QuicPathCanSend refusing
    // it -- so the fallback in QuicConnChoosePath cannot reach for it and a
    // failure on the backup cannot be answered by "there is another path".
    //
    ASSERT_FALSE(
        QuicConnHasOtherUsablePathOnPathID(
            &Connection, &Connection.Paths.Paths[1]));
}

//
// Superseding is between paths that share a path ID. A path with one of its
// own is a path in its own right, whatever address it is at.
//
TEST_F(RebindPathTest, SetActiveLeavesAPathOnAnotherPathIdAlone)
{
    InitializeRebind();

    QUIC_PATHID OtherPathID{};
    OtherPathID.Connection = &Connection;
    OtherPathID.RefCount = 1000;
#if DEBUG
    for (uint32_t i = 0; i < QUIC_PATHID_REF_COUNT; ++i) {
        OtherPathID.RefTypeCount[i] = 1000;
    }
#endif
    CxPlatListInitializeHead(&OtherPathID.DestCids);
    Connection.Paths.Paths[0].PathID = &OtherPathID;
    OtherPathID.Path = &Connection.Paths.Paths[0];

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);

    ASSERT_TRUE(Connection.Paths.Paths[1].IsActive);
    ASSERT_TRUE(Connection.Paths.Paths[0].IsActive);
    ASSERT_FALSE(Connection.Paths.Paths[0].Superseded);
}

//
// And it is the path the path ID names that supersedes the rest. Promoting any
// other path on the path ID -- QuicPathRemove's fallback picks one without
// moving the path ID -- says nothing about which address the path ID lives at,
// so it takes nothing away.
//
TEST_F(RebindPathTest, SetActiveSupersedesNothingWhenThePathIdHasNotMoved)
{
    InitializeRebind();
    PathID.Path = &Connection.Paths.Paths[0];

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);

    ASSERT_TRUE(Connection.Paths.Paths[1].IsActive);
    ASSERT_FALSE(Connection.Paths.Paths[0].Superseded);
    ASSERT_FALSE(Connection.Paths.Paths[1].Superseded);
}

//
// The slot comes back at the end of the receive batch. Without this the path
// array fills up with addresses nobody is behind -- QUIC_MAX_PATH_COUNT is 4,
// so a handful of port changes is enough -- and a path ID that has moved is
// left with two paths for the rest of the connection, the first of which is
// what QuicConnGetPathForPathID hands to loss detection.
//
TEST_F(RebindPathTest, RemoveSupersededTakesTheSlotBack)
{
    InitializeRebind();

    QuicPathSetActive(&Connection, Connection.Paths.Paths[1].ID);
    ASSERT_TRUE(Connection.Paths.Paths[0].Superseded);

    const uint32_t RebindPathId = Connection.Paths.Paths[1].ID;
    QuicPathRemoveSuperseded(&Connection);

    ASSERT_EQ(1, Connection.Paths.Count);
    ASSERT_EQ(RebindPathId, Connection.Paths.Paths[0].ID);
    ASSERT_TRUE(Connection.Paths.Paths[0].IsActive);
    ASSERT_EQ(&Connection.Paths.Paths[0], PathID.Path);
    ASSERT_EQ(&Connection.Paths.Paths[0], QuicConnGetPathForPathID(&Connection, &PathID));
    ASSERT_EQ(Connection.Paths.Paths[0].ID, Connection.Paths.PendingActivePathId);
}

//
// Nothing to do when no path was superseded, which is every other receive
// batch.
//
TEST_F(RebindPathTest, RemoveSupersededLeavesAnOrdinaryPathSetAlone)
{
    InitializeRebind();

    QuicPathRemoveSuperseded(&Connection);

    ASSERT_EQ(2, Connection.Paths.Count);
}

//
// #80: a path whose path ID has been freed keeps its slot with the path ID and
// the binding taken away, and QuicConnChoosePath's fallback can hand exactly
// that path to a flush. Asking whether its route is ready used to read
// Path->Binding->Socket.
//
// Only the datapaths that resolve routes for real ever got there -- the UDP
// ones answer "resolved" from the state above it -- so this crashed the
// XDP and QTIP legs and no others.
//
TEST_F(PathTest, RouteIsNotReadyWithoutABinding)
{
    InitializePaths(1);

    QUIC_PATH* Path = &Connection.Paths.Paths[0];
    Path->Binding = nullptr;

    //
    // Every route state, including Resolved. A resolved route used to answer
    // TRUE here, which is why #80 only ever showed on the datapaths that
    // resolve routes for real -- on UDP the caller went on to dereference the
    // binding it does not have.
    //
    Path->Route.State = RouteResolved;
    ASSERT_FALSE(CxPlatIsRouteReady(&Connection, Path));

    Path->Route.State = RouteUnresolved;
    ASSERT_FALSE(CxPlatIsRouteReady(&Connection, Path));

    Path->Route.State = RouteSuspected;
    ASSERT_FALSE(CxPlatIsRouteReady(&Connection, Path));

    Path->Route.State = RouteResolving;
    ASSERT_FALSE(CxPlatIsRouteReady(&Connection, Path));
}

TEST_F(PathTest, UpdateDestCidsPrioritizesActivePathForReplacement)
{
    InitializePaths(4);

    const uint8_t ActiveCidData[] = {0};
    const uint8_t NonActiveCidData[] = {1};
    const uint8_t ReplacementCidData[] = {2};
    QUIC_CID_LIST_ENTRY* ActiveCid =
        QuicCidNewDestination(sizeof(ActiveCidData), ActiveCidData);
    QUIC_CID_LIST_ENTRY* NonActiveCid =
        QuicCidNewDestination(sizeof(NonActiveCidData), NonActiveCidData);
    QUIC_CID_LIST_ENTRY* ReplacementCid =
        QuicCidNewDestination(sizeof(ReplacementCidData), ReplacementCidData);
    ASSERT_NE(nullptr, ActiveCid);
    ASSERT_NE(nullptr, NonActiveCid);
    ASSERT_NE(nullptr, ReplacementCid);
    AddDestCid(*ActiveCid, true, Connection.Paths.Paths[0].ID);
    AddDestCid(*NonActiveCid, true, Connection.Paths.Paths[1].ID);
    AddDestCid(*ReplacementCid);
    ActiveCid->CID.Retired = TRUE;
    NonActiveCid->CID.Retired = TRUE;
    Connection.Paths.Paths[0].DestCid = ActiveCid;
    Connection.Paths.Paths[1].DestCid = NonActiveCid;

    QuicPathUpdateDestCids(&Connection.Paths, &Connection);

    //
    // The active path takes the one unused CID, and the non-active path whose
    // CID was retired with nothing to replace it is removed. Paths 2 and 3
    // differ from upstream: they have no destination CID at all, which on this
    // fork means their path id is new and the peer has not issued CIDs for it
    // yet (#196 asks and waits), so the sweep leaves them where they are.
    // Upstream removes them, which is why its expectation here is a count of 1.
    //
    ASSERT_EQ(3, Connection.Paths.Count);
    ASSERT_EQ(ReplacementCid, Connection.Paths.Paths[0].DestCid);
    ASSERT_TRUE(ReplacementCid->CID.UsedLocally);
    ASSERT_TRUE(Connection.Paths.Paths[0].InitiatedCidUpdate);
    ASSERT_EQ(0U, Connection.Paths.Paths[0].ID);
    //
    // The removal shifted the two CID-less paths down a slot.
    //
    ASSERT_EQ(2U, Connection.Paths.Paths[1].ID);
    ASSERT_EQ(3U, Connection.Paths.Paths[2].ID);
    ASSERT_FALSE(Connection.Paths.Paths[3].InUse);
#if DEBUG
    ASSERT_EQ(Connection.Paths.Paths[0].ID, ReplacementCid->AssignedPathId);
#endif

    //
    // The list these came from is the path id's, not the connection's.
    //
    CxPlatListEntryRemove(&ActiveCid->Link);
    CxPlatListEntryRemove(&NonActiveCid->Link);
    CxPlatListEntryRemove(&ReplacementCid->Link);
    CXPLAT_FREE(ActiveCid, QUIC_POOL_CIDLIST);
    CXPLAT_FREE(NonActiveCid, QUIC_POOL_CIDLIST);
    CXPLAT_FREE(ReplacementCid, QUIC_POOL_CIDLIST);
}

//
// #264: the validation clock of a path created for a stateless-punch request
// starts when the request is acknowledged, not when the path is created.
//
// The fixture reaches the real timer functions, which is what these are about,
// and that works because of two properties of a zeroed connection worth
// stating rather than relying on quietly:
//
//   - every entry of ExpirationTimes is 0, so the earliest expiration never
//     changes however this timer is armed or cancelled, and QuicConnTimerSetEx
//     never reaches the timer wheel on Connection->Worker, which the fixture
//     does not have. ExpirationTimes[QUIC_CONN_TIMER_PATH_VALIDATION] is still
//     written, so UINT64_MAX reads as "cancelled" and anything else as "armed".
//
//   - a client that has not started cannot send flags yet, so the
//     QuicSendSetSendFlag in the retry branch records the flag and
//     QuicSendCanSendFlagsNow declines the flush -- which would otherwise
//     allocate an operation from the partition's pools and queue the
//     connection on that same absent worker.
//
class PunchPathTest : public PathTest {
protected:
    QUIC_PARTITION Partition{};

    void SetUp() override
    {
        PathTest::SetUp();
        ((QUIC_HANDLE*)&Connection)->Type = QUIC_HANDLE_TYPE_CONNECTION_CLIENT;
        //
        // Giving up on a path counts a perf counter, and the counter array is
        // the only thing these tests use the partition for.
        //
        Connection.Partition = &Partition;
    }

    //
    // Two paths: slot 0 the path the connection is running on, slot 1 a path
    // the reconciler has just opened for a punch request. Slot 1 is as
    // QuicConnAddPath and the reconciler leave it -- validating, first
    // PATH_CHALLENGE queued and counted, clock held -- with the clock reading
    // whatever the caller wants to have elapsed since the request was queued.
    //
    QUIC_PATH* PreparePunchPath(uint64_t PathValidationStartTime)
    {
        InitializePaths(2);
        //
        // What QuicPathInitialize gives a path with no RTT sample yet, which
        // the validation timeout is computed from and which
        // QuicLossDetectionComputeProbeTimeout asserts is there at all. With
        // the fixture's 333 ms initial RTT the timeout is 3 x (333 + 4 x 166.5)
        // = 2997 ms -- above the 6 x 333 ms floor -- and its three intervals
        // are 999 ms each.
        //
        for (uint8_t i = 0; i < Connection.Paths.Count; ++i) {
            Connection.Paths.Paths[i].SmoothedRtt =
                MS_TO_US(Connection.Settings.InitialRttMs);
            Connection.Paths.Paths[i].RttVariance =
                Connection.Paths.Paths[i].SmoothedRtt / 2;
        }
        QUIC_PATH* Path = &Connection.Paths.Paths[1];
        Path->StatelessPunchAttempt = TRUE;
        Path->PunchRequestUnacked = TRUE;
        //
        // Through the clock start, so the path carries the latched budget every
        // path with a validation in progress has, and then backdated to where
        // the caller wants it.
        //
        QuicConnPathValidationClockStart(&Connection, Path);
        Path->PathValidationStartTime = PathValidationStartTime;
        Path->ChallengeCount = 1;
        return Path;
    }

    uint64_t ValidationTimer() const
    {
        return Connection.ExpirationTimes[QUIC_CONN_TIMER_PATH_VALIDATION];
    }
};

//
// Nothing is due on a path whose request has not landed, so the timer is not
// armed for it at all. The validation timeout in #264 ran out while the
// request was still queued; with the clock held there is no deadline to run
// out.
//
TEST_F(PunchPathTest, ValidationTimerPassesOverAPathAwaitingItsPunchAck)
{
    QUIC_PATH* Path = PreparePunchPath(CxPlatTimeUs64());

    QuicConnPathValidationTimerUpdate(&Connection);
    ASSERT_EQ(UINT64_MAX, ValidationTimer());

    //
    // And the hold is the only reason: the same path with the request
    // acknowledged is a validation the timer arms for.
    //
    Path->PunchRequestUnacked = FALSE;
    QuicConnPathValidationTimerUpdate(&Connection);
    ASSERT_NE(UINT64_MAX, ValidationTimer());
}

//
// The acknowledgement starts the clock from itself, discarding however long
// the request waited to be sent.
//
TEST_F(PunchPathTest, PunchAckStartsTheValidationClock)
{
    //
    // Four seconds, which is what #264's request spent in a congested relay
    // path's queue -- a second more than the whole validation timeout.
    //
    const uint64_t Queued = CxPlatTimeUs64() - MS_TO_US(4000);
    QUIC_PATH* Path = PreparePunchPath(Queued);

    QuicConnPathValidationTimerUpdate(&Connection);
    ASSERT_EQ(UINT64_MAX, ValidationTimer());

    const uint64_t BeforeAck = CxPlatTimeUs64();
    QuicConnOnPunchRequestAcked(&Connection, Path->ID);

    ASSERT_FALSE(Path->PunchRequestUnacked);
    ASSERT_GE(Path->PathValidationStartTime, BeforeAck);
    ASSERT_NE(UINT64_MAX, ValidationTimer());

    //
    // And a PATH_CHALLENGE goes with it -- the best-timed probe the path gets,
    // since the server punched when it read the request this acknowledges.
    // Without consuming a retry: ChallengeCount stays where path creation put
    // it, so the timer still owes the two it was going to send.
    //
    ASSERT_TRUE(Path->SendChallenge);
    ASSERT_EQ(1, Path->ChallengeCount);
    ASSERT_TRUE(
        Connection.Send.SendFlags & QUIC_CONN_SEND_FLAG_PATH_CHALLENGE);
}

//
// The whole point, end to end through the timer handler: a request that has
// been queued for longer than the validation timeout does not cost the path.
//
TEST_F(PunchPathTest, ValidationTimeoutLeavesAPathAwaitingItsPunchAckAlone)
{
    QUIC_PATH* Path = PreparePunchPath(CxPlatTimeUs64() - MS_TO_US(4000));

    QuicConnProcessPathValidationTimerOperation(&Connection);

    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_TRUE(Path->InUse);
    ASSERT_TRUE(Path->PunchRequestUnacked);
    ASSERT_EQ(1, Path->ChallengeCount);
    ASSERT_FALSE(Path->SendChallenge);

    //
    // The same elapsed time without the hold is the failure this fixes: the
    // path is given up on and removed.
    //
    Path->PunchRequestUnacked = FALSE;
    QuicConnProcessPathValidationTimerOperation(&Connection);

    ASSERT_EQ(1, Connection.Paths.Count);
}

//
// A retry boundary passed while the request was queued is not owed either: the
// elapsed time the handler would read is time the request spent waiting, not
// time a challenge spent unanswered.
//
TEST_F(PunchPathTest, ValidationRetryWaitsForThePunchAck)
{
    //
    // A second and a half: past the first of the three 999 ms retry boundaries
    // and well inside the deadline.
    //
    QUIC_PATH* Path = PreparePunchPath(CxPlatTimeUs64() - MS_TO_US(1500));

    QuicConnProcessPathValidationTimerOperation(&Connection);
    ASSERT_EQ(1, Path->ChallengeCount);
    ASSERT_FALSE(Path->SendChallenge);

    //
    // Acknowledged, and the boundary is counted from there -- so the retry
    // that was not due a moment ago is still not due now, and the path is
    // waiting on a timer rather than on nothing. The challenge the
    // acknowledgement itself queues is not one of the retries, which is what
    // the unchanged count says.
    //
    QuicConnOnPunchRequestAcked(&Connection, Path->ID);
    Path->SendChallenge = FALSE;
    QuicConnProcessPathValidationTimerOperation(&Connection);
    ASSERT_EQ(1, Path->ChallengeCount);
    ASSERT_FALSE(Path->SendChallenge);
    ASSERT_NE(UINT64_MAX, ValidationTimer());

    //
    // And the same handler on a path that has been validating for that long
    // with nothing holding it does queue the second challenge, which is the
    // behaviour the hold defers rather than removes.
    //
    Path->PathValidationStartTime = CxPlatTimeUs64() - MS_TO_US(1500);
    QuicConnProcessPathValidationTimerOperation(&Connection);
    ASSERT_EQ(2, Path->ChallengeCount);
    ASSERT_TRUE(Path->SendChallenge);
}

//
// A path that validated while its request was in flight -- the hole was
// already open, so the PATH_RESPONSE beat the acknowledgement back -- has no
// clock for the acknowledgement to restart.
//
TEST_F(PunchPathTest, PunchAckDoesNotRestartAValidatedPath)
{
    const uint64_t Queued = CxPlatTimeUs64() - MS_TO_US(4000);
    QUIC_PATH* Path = PreparePunchPath(Queued);

    //
    // Validated with the hold still on, which QuicPathSetValid does not in
    // fact leave behind -- it clears the hold itself, so the guard this
    // exercises is the second line rather than the first. Set that way on
    // purpose: with the hold cleared the call returns at the guard above and
    // this test would pass with the IsPeerValidated branch deleted.
    //
    Path->IsPeerValidated = TRUE;

    QuicConnOnPunchRequestAcked(&Connection, Path->ID);

    ASSERT_FALSE(Path->PunchRequestUnacked);
    ASSERT_EQ(Queued, Path->PathValidationStartTime);
    ASSERT_FALSE(Path->SendChallenge);
}

//
// A path still waiting for a destination CID has not challenged yet, and
// QuicPathIDAssignCids starts its clock when one arrives. The acknowledgement
// releases the hold and leaves the clock where it found it.
//
TEST_F(PunchPathTest, PunchAckLeavesAPathWithNoChallengeYetUnstarted)
{
    QUIC_PATH* Path = PreparePunchPath(0);
    Path->ChallengeCount = 0;
    Path->DestCid = nullptr;

    QuicConnOnPunchRequestAcked(&Connection, Path->ID);

    ASSERT_FALSE(Path->PunchRequestUnacked);
    ASSERT_EQ(0U, Path->PathValidationStartTime);
}

//
// An acknowledgement for a path that has gone away, and one for a path that
// never asked for a punch, both do nothing -- the first is what makes
// abandoning an attempt enough on its own, the second that the frame's path id
// is matched rather than assumed.
//
TEST_F(PunchPathTest, PunchAckIgnoresEveryOtherPath)
{
    QUIC_PATH* Path = PreparePunchPath(CxPlatTimeUs64() - MS_TO_US(4000));
    const uint64_t Held = Path->PathValidationStartTime;

    QuicConnOnPunchRequestAcked(&Connection, Connection.Paths.NextPathId);
    ASSERT_TRUE(Path->PunchRequestUnacked);
    ASSERT_EQ(Held, Path->PathValidationStartTime);

    QuicConnOnPunchRequestAcked(&Connection, Connection.Paths.Paths[0].ID);
    ASSERT_TRUE(Path->PunchRequestUnacked);
    ASSERT_EQ(Held, Path->PathValidationStartTime);
}

//
// The other half of #264: a punch request queued while the path that has to
// carry it is over its congestion window. The window belongs to the path the
// connection is already running on, and the request is for a different path
// entirely, so nothing about the request's own urgency is visible to it.
//
// Slot 0 is that carrying path, and the fixture's path id holds the congestion
// control both slots share -- which is what makes these tests short: filling
// slot 0's window is filling the one the exemption is granted on.
//
class PunchSendTest : public PathTest {
protected:
    void SetUp() override
    {
        PathTest::SetUp();
        InitializePaths(2);
        //
        // What QuicPathSetValid leaves a validated path with, and a punch
        // request only ever leaves on one. A zeroed path has no allowance at
        // all, which amplification protection reads as "send nothing".
        //
        for (uint8_t i = 0; i < Connection.Paths.Count; ++i) {
            Connection.Paths.Paths[i].Allowance = UINT32_MAX;
        }
    }

    QUIC_PATH* CarryingPath()
    {
        return &Connection.Paths.Paths[0];
    }

    QUIC_PATH* PunchedPath()
    {
        return &Connection.Paths.Paths[1];
    }

    //
    // Overfilled rather than filled exactly, so that the test does not have to
    // reproduce Cubic's initial window arithmetic to know it is blocked.
    //
    void FillTheWindow()
    {
        QuicCongestionControlOnDataSent(&PathID.CongestionControl, 1000000);
        ASSERT_FALSE(QuicCongestionControlCanSend(&PathID.CongestionControl));
    }

    //
    // Both halves of a queued request: the path that is waiting for one, and
    // the connection flag QuicSendFlush raises for it.
    //
    void QueueAPunchRequest()
    {
        PunchedPath()->SendStatelessPunch = TRUE;
        Connection.Send.SendFlags |= QUIC_CONN_SEND_FLAG_STATELESS_PUNCH_ME_NOW;
    }

    uint8_t Exemptions() const
    {
        return QuicCongestionControlGetExemptions(&PathID.CongestionControl);
    }
};

//
// The case the issue is about. One packet's worth of exemption, which is what
// the writer needs and no more, and the window reports it can send again so
// the flush does not mask the flag away.
//
TEST_F(PunchSendTest, PunchRequestLeavesAFullWindow)
{
    FillTheWindow();
    QueueAPunchRequest();

    ASSERT_TRUE(QuicSendGrantPunchRequestExemption(&Connection.Send, CarryingPath()));

    ASSERT_EQ(1, Exemptions());
    ASSERT_TRUE(QuicCongestionControlCanSend(&PathID.CongestionControl));
}

//
// An open window carries the request on its own. An exemption granted here
// would survive to be spent on the next packet to leave, which need not be the
// one with the request in it.
//
TEST_F(PunchSendTest, PunchRequestNeedsNothingFromAnOpenWindow)
{
    QueueAPunchRequest();

    ASSERT_FALSE(QuicSendGrantPunchRequestExemption(&Connection.Send, CarryingPath()));

    ASSERT_EQ(0, Exemptions());
}

//
// Nothing queued, nothing granted. Every flush reaches this, not just the ones
// with a request to send.
//
TEST_F(PunchSendTest, NoPunchRequestLeavesTheWindowAlone)
{
    FillTheWindow();

    ASSERT_FALSE(QuicSendGrantPunchRequestExemption(&Connection.Send, CarryingPath()));

    ASSERT_EQ(0, Exemptions());
    ASSERT_FALSE(QuicCongestionControlCanSend(&PathID.CongestionControl));
}

//
// A PTO probe exempts two packets. A flush that lands while those are still
// unspent must not assign its one over them, which is why the guard asks
// whether the path can send rather than whether the window is full.
//
TEST_F(PunchSendTest, PunchRequestDoesNotCutAProbeExemptionDown)
{
    FillTheWindow();
    QuicCongestionControlSetExemption(&PathID.CongestionControl, 2);
    QueueAPunchRequest();

    ASSERT_FALSE(QuicSendGrantPunchRequestExemption(&Connection.Send, CarryingPath()));

    ASSERT_EQ(2, Exemptions());
}

//
// The flag outliving the path that asked. QuicSendFlush raises it and the
// writer takes it down, but nothing lowers it when the last waiting path is
// removed in between -- and a flush that unmasks it with nothing behind it
// builds a control packet the writer frames nothing into.
//
TEST_F(PunchSendTest, PunchRequestNeedsAPathStillWaitingForOne)
{
    FillTheWindow();
    QueueAPunchRequest();
    PunchedPath()->SendStatelessPunch = FALSE;

    ASSERT_FALSE(QuicSendGrantPunchRequestExemption(&Connection.Send, CarryingPath()));

    ASSERT_EQ(0, Exemptions());
}

//
// Amplification protection stops the send loop before it builds anything, so an
// exemption granted here would be left behind for whatever sends next to spend.
//
TEST_F(PunchSendTest, PunchRequestWaitsForAnAmplificationAllowance)
{
    FillTheWindow();
    QueueAPunchRequest();
    CarryingPath()->Allowance = 0;

    ASSERT_FALSE(QuicSendGrantPunchRequestExemption(&Connection.Send, CarryingPath()));

    ASSERT_EQ(0, Exemptions());
}

//
// The fixtures below reach QuicSendQueueFlush for real, which the other
// fixtures in this file deliberately do not, because in both of the bugs they
// cover the missing flush is the whole of what the fix is. Three things make
// that safe without a worker:
//
//   - Partition.OperPool is initialized, so QuicConnAllocOperation has
//     somewhere to allocate the FLUSH_SEND operation from, and the partition's
//     counter array is there for QuicOperationEnqueue to count it on.
//
//   - OperQ.ActivelyProcessing is TRUE, which is the truth of it: a timer
//     expiry is itself an operation being processed. QuicOperationEnqueue then
//     answers FALSE -- the connection is already on a worker as far as it is
//     concerned -- so QuicConnQueueOper never reaches
//     QuicWorkerQueueConnection, and Connection->Worker stays unused.
//
//   - A 1-RTT write key, which is all QuicSendCanSendFlagsNow asks for before
//     it lets a flush be queued at all. The key itself is never dereferenced
//     here; nothing builds a packet.
//
// State.Initialized is set for the assert at the top of QuicConnQueueOper,
// which otherwise insists a connection queueing work before initialization is
// a server.
//
class PathFlushTest : public PathTest {
protected:
    QUIC_PARTITION Partition{};
    QUIC_BINDING Binding{};

    void SetUp() override
    {
        PathTest::SetUp();
        Connection.Partition = &Partition;
        CxPlatPoolInitialize(
            FALSE, sizeof(QUIC_OPERATION), QUIC_POOL_OPER, &Partition.OperPool);
        //
        // The queue is stood up and taken down by hand. operation.c is C and
        // operation.h is not wrapped in extern "C", so the test cannot declare
        // QuicOperationQueueInitialize with the linkage it was compiled with --
        // the header has already declared it with the other one. Everything the
        // queue is made of is inline, which is the same remedy AckTrackerTest
        // uses for the path id set.
        //
        Connection.OperQ.ActivelyProcessing = TRUE;
        CxPlatDispatchLockInitialize(&Connection.OperQ.Lock);
        CxPlatListInitializeHead(&Connection.OperQ.List);
        Connection.OperQ.PriorityTail = &Connection.OperQ.List.Flink;
        Connection.State.Initialized = TRUE;
        Connection.State.Connected = TRUE;
        Connection.Crypto.TlsState.WriteKey = QUIC_PACKET_KEY_1_RTT;

        //
        // Two paths on the one mock path id the base fixture carries, which is
        // a connection that did not negotiate multipath: there every path of
        // the connection answers for Paths[0]'s path id.
        //
        InitializePaths(2);
        for (uint8_t i = 0; i < Connection.Paths.Count; ++i) {
            Connection.Paths.Paths[i].Binding = &Binding;
        }
        CxPlatListInitializeHead(&Connection.Send.SendStreams);
    }

    void TearDown() override
    {
        while (!CxPlatListIsEmpty(&Connection.OperQ.List)) {
            QUIC_OPERATION* Oper =
                CXPLAT_CONTAINING_RECORD(
                    CxPlatListRemoveHead(&Connection.OperQ.List),
                    QUIC_OPERATION,
                    Link);
            //
            // All QuicOperationFree does for a FLUSH_SEND.
            //
            CxPlatPoolFree(Oper);
        }
        CxPlatDispatchLockUninitialize(&Connection.OperQ.Lock);
        CxPlatPoolUninitialize(&Partition.OperPool);
        PathTest::TearDown();
    }

    //
    // Both halves of a queued flush: the connection's own record of it, and the
    // operation itself on the queue.
    //
    BOOLEAN FlushQueued() const
    {
        if (!Connection.Send.FlushOperationPending) {
            return FALSE;
        }
        for (CXPLAT_LIST_ENTRY* Link = Connection.OperQ.List.Flink;
                Link != &Connection.OperQ.List;
                Link = Link->Flink) {
            if (CXPLAT_CONTAINING_RECORD(Link, QUIC_OPERATION, Link)->Type ==
                    QUIC_OPER_TYPE_FLUSH_SEND) {
                return TRUE;
            }
        }
        return FALSE;
    }
};

//
// #237: the per-path keep alive stops on every path of a connection once one
// path leaves QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE raised behind it.
//
class PathKeepAliveTest : public PathFlushTest {
protected:
    static const uint32_t KeepAliveMs = 100;

    void SetUp() override
    {
        PathFlushTest::SetUp();
        Connection.Settings.PathKeepAliveIntervalMs = KeepAliveMs;
    }

    //
    // Both paths last sent a whole interval ago, so both are due one.
    //
    void MakeEveryPathDue()
    {
        const uint64_t TimeNow = CxPlatTimeUs64();
        for (uint8_t i = 0; i < Connection.Paths.Count; ++i) {
            Connection.Paths.Paths[i].LastSendTimeUs =
                TimeNow - MS_TO_US((uint64_t)KeepAliveMs) - 1;
        }
    }
};

//
// The fix. QuicSendPathKeepAlives has re-raised the flag for a path it could
// not send on, so the flag is already set when the timer comes round again --
// and QuicSendSetSendFlag, which only queues a flush on the edge, does nothing
// with it. Without the flush here the keep alives both paths are owed are
// never built: this is the state the connection in #237 sat in for the rest of
// its life, ticking every 100 ms and sending nothing.
//
TEST_F(PathKeepAliveTest, AFlushIsQueuedEvenWhenTheFlagIsAlreadyRaised)
{
    MakeEveryPathDue();
    Connection.Send.SendFlags |= QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE;

    QuicConnPathKeepAliveTimerUpdate(&Connection);

    ASSERT_TRUE(FlushQueued());
    ASSERT_TRUE(Connection.Paths.Paths[0].SendKeepAlive);
    ASSERT_TRUE(Connection.Paths.Paths[1].SendKeepAlive);
}

//
// The ordinary case, which worked before and has to keep working: the flag was
// clear, so QuicSendSetSendFlag raises it and queues the flush itself.
//
TEST_F(PathKeepAliveTest, AFlushIsQueuedWhenTheFlagWasClear)
{
    MakeEveryPathDue();

    QuicConnPathKeepAliveTimerUpdate(&Connection);

    ASSERT_TRUE(FlushQueued());
    ASSERT_TRUE(!!(Connection.Send.SendFlags & QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE));
}

//
// Nothing is owed, so nothing is asked for. A flush queued on every tick
// regardless would be a packet's worth of work per interval on a connection
// that is sending normally.
//
TEST_F(PathKeepAliveTest, NothingIsQueuedWhileEveryPathIsStillFresh)
{
    const uint64_t TimeNow = CxPlatTimeUs64();
    for (uint8_t i = 0; i < Connection.Paths.Count; ++i) {
        Connection.Paths.Paths[i].LastSendTimeUs = TimeNow;
    }

    QuicConnPathKeepAliveTimerUpdate(&Connection);

    ASSERT_FALSE(FlushQueued());
    ASSERT_FALSE(Connection.Paths.Paths[0].SendKeepAlive);
    ASSERT_FALSE(Connection.Paths.Paths[1].SendKeepAlive);
}

//
// A path with no binding is passed over -- the slot of a path id that has been
// freed, which is what #80 was about -- and with no other path due there is
// nothing to flush for.
//
TEST_F(PathKeepAliveTest, APathWithNoBindingIsNotOwedOne)
{
    MakeEveryPathDue();
    Connection.Paths.Paths[0].Binding = nullptr;
    Connection.Paths.Paths[1].Binding = nullptr;

    QuicConnPathKeepAliveTimerUpdate(&Connection);

    ASSERT_FALSE(FlushQueued());
    ASSERT_FALSE(Connection.Paths.Paths[0].SendKeepAlive);
    ASSERT_FALSE(Connection.Paths.Paths[1].SendKeepAlive);
}

//
// #271: a server that stopped sending for good -- not even an ACK -- once the
// peer opened a second path, and that the peer gave up on a disconnect timeout
// later.
//
// The send allowance belongs to the path and the blocked reason belongs to the
// path id, and without multipath every path of the connection answers for
// Paths[0]'s path id. So a second path with allowance to spare clears the
// reason that the active path is still blocked under, and nothing is left
// afterwards to say that sending has to be restarted.
//
class PathAllowanceTest : public PathFlushTest {
protected:
    QUIC_PATH* Active()
    {
        return &Connection.Paths.Paths[0];
    }

    QUIC_PATH* Second()
    {
        return &Connection.Paths.Paths[1];
    }

    static uint32_t MinAllowance(const QUIC_PATH* Path)
    {
        return QuicPathGetMinSendAllowance(Path);
    }

    static BOOLEAN IsBlocked(const QUIC_PATH* Path)
    {
        return Path->Allowance < MinAllowance(Path);
    }

    BOOLEAN AmplificationMarked() const
    {
        return
            !!(PathID.OutFlowBlockedReasons &
                QUIC_FLOW_BLOCKED_AMPLIFICATION_PROT);
    }

    //
    // Forget a flush that has already been queued, the way a worker picking the
    // operation up does, so that what the next assertion sees is the next
    // flush and not this one.
    //
    void ForgetQueuedFlush()
    {
        Connection.Send.FlushOperationPending = FALSE;
        while (!CxPlatListIsEmpty(&Connection.OperQ.List)) {
            CxPlatPoolFree(
                CXPLAT_CONTAINING_RECORD(
                    CxPlatListRemoveHead(&Connection.OperQ.List),
                    QUIC_OPERATION,
                    Link));
        }
        Connection.OperQ.PriorityTail = &Connection.OperQ.List.Flink;
    }

    //
    // What the active path looks like after QuicConnRecvPostProcessing has
    // asked the peer to prove it again -- which it does to the active path
    // whenever a second path appears and multipath was not negotiated -- and
    // after the path has then spent its allowance down sending the challenge.
    //
    void BlockTheActivePath()
    {
        Active()->IsPeerValidated = FALSE;
        QuicPathSetAllowance(
            &Connection, Active(), MinAllowance(Active()) - 1);
        ASSERT_TRUE(IsBlocked(Active()));
        ASSERT_TRUE(AmplificationMarked());
    }

    //
    // A packet arriving on the second path, which is not validated either but
    // has room left in its own allowance. The reason it clears is the shared
    // path id's, so it is the one the active path put there.
    //
    void ClearTheReasonFromTheSecondPath()
    {
        Second()->IsPeerValidated = FALSE;
        QuicPathSetAllowance(
            &Connection, Second(), MinAllowance(Second()) * 4);
        ASSERT_FALSE(AmplificationMarked());
        ASSERT_TRUE(IsBlocked(Active()));
    }
};

//
// The fix, at the moment the connection in #271 died: the active path is
// validated, which hands it UINT32_MAX of allowance, and the only record that
// it had been blocked is its own allowance. QuicPathSetValid has already set
// IsPeerValidated by the time it calls here, and the shared reason was cleared
// by the second path three steps ago, so both of the things this used to
// consult say there is nothing to do.
//
TEST_F(PathAllowanceTest, AFlushIsQueuedWhenAValidatedPathLeavesABlockBehind)
{
    Connection.Send.SendFlags = QUIC_CONN_SEND_FLAG_ACK;

    BlockTheActivePath();
    ClearTheReasonFromTheSecondPath();
    ForgetQueuedFlush();

    Active()->IsPeerValidated = TRUE;
    QuicPathSetAllowance(&Connection, Active(), UINT32_MAX);

    ASSERT_TRUE(FlushQueued());
}

//
// The same, one step earlier: the active path is still unvalidated and gets
// its allowance back from an arriving packet rather than from validation. The
// reason has already been cleared by the second path, so the removal answers
// FALSE and used to take the flush down with it.
//
TEST_F(PathAllowanceTest, AFlushIsQueuedWhenAnUnvalidatedPathIsGivenAllowanceBack)
{
    Connection.Send.SendFlags = QUIC_CONN_SEND_FLAG_ACK;

    BlockTheActivePath();
    ClearTheReasonFromTheSecondPath();
    ForgetQueuedFlush();

    QuicPathIncrementAllowance(
        &Connection, Active(), MinAllowance(Active()) * 4);

    ASSERT_FALSE(IsBlocked(Active()));
    ASSERT_TRUE(FlushQueued());
}

//
// Stream data waiting is reason enough. The flags alone used to be the test,
// which left a connection whose only pending work was stream data waiting for
// whatever queued the next flush -- and on a path that has just stopped being
// amplification-blocked, nothing does.
//
TEST_F(PathAllowanceTest, AFlushIsQueuedForWaitingStreamDataAlone)
{
    CXPLAT_LIST_ENTRY SendLink;
    CxPlatListInsertTail(&Connection.Send.SendStreams, &SendLink);

    BlockTheActivePath();
    ForgetQueuedFlush();

    QuicPathSetAllowance(&Connection, Active(), UINT32_MAX);

    ASSERT_EQ(0ULL, Connection.Send.SendFlags);
    ASSERT_TRUE(FlushQueued());

    CxPlatListEntryRemove(&SendLink);
}

//
// Nothing is queued while the path is still blocked: a flush that could build
// nothing is work for the worker and a trace line for whoever reads the log
// afterwards.
//
TEST_F(PathAllowanceTest, NothingIsQueuedWhileThePathIsStillBlocked)
{
    Connection.Send.SendFlags = QUIC_CONN_SEND_FLAG_ACK;

    BlockTheActivePath();

    ASSERT_FALSE(FlushQueued());
}

//
// And nothing is queued when there was nothing waiting behind the block. The
// reason still goes, because it is the path id's and the path id is no longer
// blocked on this path's account.
//
TEST_F(PathAllowanceTest, NothingIsQueuedWithNothingWaitingBehindTheBlock)
{
    BlockTheActivePath();
    ForgetQueuedFlush();

    QuicPathSetAllowance(&Connection, Active(), UINT32_MAX);

    ASSERT_FALSE(AmplificationMarked());
    ASSERT_FALSE(FlushQueued());
}

//
// #273: a path validation judged against a budget it never had. The budget
// comes from the path's PTO, and a path's first RTT sample is usually the
// acknowledgement of the very packet that carried its first PATH_CHALLENGE --
// so a budget read again after that sample is a different number from the one
// the retries were spaced out of. In the kernel BVT run that found this, a
// retry armed 191 ms into a 573 ms budget met a 300 ms budget when the timer
// fired at 319 ms, and the path was abandoned without one challenge re-sent.
//
// Built on PunchPathTest for its partition -- giving up on a path counts a
// perf counter -- and for the two-path setup, which is the shape every one of
// these needs: a path to validate and another for the connection to live on,
// since the handler only abandons a path while a usable one remains.
//
class PathValidationBudgetTest : public PunchPathTest {
protected:
    //
    // An ordinary path validating, as QuicConnAddPath leaves one: nothing held
    // and no punch request, with the clock started on measurements the caller
    // chooses. Handed in because what the budget does depends on what the path
    // claimed to know when its clock started, and the fixture's own paths all
    // start at the configured initial RTT.
    //
    QUIC_PATH* PrepareValidatingPath(uint64_t SmoothedRtt)
    {
        QUIC_PATH* Path = PreparePunchPath(0);
        Path->StatelessPunchAttempt = FALSE;
        Path->PunchRequestUnacked = FALSE;
        Path->SmoothedRtt = SmoothedRtt;
        Path->RttVariance = SmoothedRtt / 2;
        QuicConnPathValidationClockStart(&Connection, Path);
        return Path;
    }

    //
    // What the acknowledgement of the first PATH_CHALLENGE does to a path on
    // anything as fast as loopback, which is where #273's 0.289 ms came from.
    //
    static void TakeTheFirstRttSample(QUIC_PATH* Path)
    {
        Path->SmoothedRtt = 289;
        Path->RttVariance = 144;
    }

    //
    // Put the clock back, so the handler reads the given time as elapsed.
    //
    static void BackdateClock(QUIC_PATH* Path, uint64_t ElapsedUs)
    {
        Path->PathValidationStartTime = CxPlatTimeUs64() - ElapsedUs;
    }
};

//
// A path whose own measurements say less than the floor is latched at the
// floor, and stays there. The floor is 6 x the configured initial RTT, so this
// is the budget most re-validations of an established path get.
//
TEST_F(PathValidationBudgetTest, TheFloorIsLatchedLikeAnyOtherBudget)
{
    //
    // Loopback measurements: 3 x (0.289 + 4 x 0.144) ms asks for nothing like
    // the 6 x 333 ms the floor gives it.
    //
    QUIC_PATH* Path = PrepareValidatingPath(289);
    ASSERT_EQ(MS_TO_US(1998ull), Path->PathValidationTimeoutUs);

    //
    // And a measurement arriving afterwards does not move it, in either
    // direction: this one would raise the budget rather than lower it, and the
    // schedule is no more allowed to grow under the timer than to shrink.
    //
    Path->SmoothedRtt = MS_TO_US(2000ull);
    Path->RttVariance = Path->SmoothedRtt / 2;
    QuicConnPathValidationTimerUpdate(&Connection);
    ASSERT_EQ(MS_TO_US(1998ull), Path->PathValidationTimeoutUs);
    ASSERT_EQ(
        Path->PathValidationStartTime + MS_TO_US(666ull), ValidationTimer());
}

//
// #273 itself, with its own numbers: the sample arrives, the timer is late,
// and the path is owed a challenge rather than a grave.
//
TEST_F(PathValidationBudgetTest, AValidationIsNotCutShortByItsFirstRttSample)
{
    //
    // 50 ms initial RTT and 41 ms of peer max_ack_delay make a PTO of 191 ms,
    // so a 573 ms budget with boundaries at 191 and 382 ms.
    //
    Connection.Settings.InitialRttMs = 50;
    Connection.PeerTransportParams.MaxAckDelay = 41;
    QUIC_PATH* Path = PrepareValidatingPath(MS_TO_US(50ull));
    ASSERT_EQ(MS_TO_US(573ull), Path->PathValidationTimeoutUs);

    TakeTheFirstRttSample(Path);
    //
    // Where the timer actually fired: 128 ms after the 191 ms boundary it was
    // armed for, which a loaded machine running a debug build will do.
    //
    BackdateClock(Path, MS_TO_US(319ull));

    QuicConnProcessPathValidationTimerOperation(&Connection);

    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(2, Path->ChallengeCount);
    ASSERT_TRUE(Path->SendChallenge);
}

//
// The boundary the timer is armed for stays where it was put. A path that gets
// faster mid-validation would otherwise have the interval recomputed under it,
// and the timer would be armed for a boundary the handler has a different
// opinion about.
//
TEST_F(PathValidationBudgetTest, TheArmedBoundaryDoesNotMoveWhenThePathGetsFaster)
{
    //
    // Measurements above the floor at clock start, which is the case the floor
    // cannot cover: 2 s smoothed makes a 6 s PTO, an 18 s budget and 6 s
    // boundaries. A relay or a satellite hop looks like this.
    //
    QUIC_PATH* Path = PrepareValidatingPath(MS_TO_US(2000ull));
    ASSERT_EQ(MS_TO_US(18000ull), Path->PathValidationTimeoutUs);

    QuicConnPathValidationTimerUpdate(&Connection);
    const uint64_t Armed = ValidationTimer();
    ASSERT_EQ(Path->PathValidationStartTime + MS_TO_US(6000ull), Armed);

    TakeTheFirstRttSample(Path);
    QuicConnPathValidationTimerUpdate(&Connection);

    ASSERT_EQ(Armed, ValidationTimer());
}

//
// And the deadline with it: the handler reads the budget the clock started
// with, so a boundary the timer was armed for is a boundary the handler still
// considers due.
//
TEST_F(PathValidationBudgetTest, TheDeadlineDoesNotMoveWhenThePathGetsFaster)
{
    QUIC_PATH* Path = PrepareValidatingPath(MS_TO_US(2000ull));
    TakeTheFirstRttSample(Path);

    //
    // The first boundary of the budget the clock started with, and well past
    // the 2997 ms one recomputed from the sample would allow.
    //
    BackdateClock(Path, MS_TO_US(6000ull));

    QuicConnProcessPathValidationTimerOperation(&Connection);

    ASSERT_EQ(2, Connection.Paths.Count);
    ASSERT_EQ(2, Path->ChallengeCount);
    ASSERT_TRUE(Path->SendChallenge);
}
