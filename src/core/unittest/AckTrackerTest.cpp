/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    Unit tests for routing the acknowledgement of an ACK frame back to the ack
    tracker it came from.

    With multipath, one 1-RTT packet carries a PATH_ACK for every path ID that
    has packets to acknowledge, and the packet goes out on just one of them. So
    the acknowledgement of that packet has to be taken apart again: each frame
    belongs to the path ID it named, not to the path ID that carried it.

    Applying them all to the carrier instead is #267. The carrier's tracker took
    another path ID's largest acknowledged packet number as its floor -- far
    ahead of its own, since a path ID opened later starts numbering at zero --
    and dropped received packet numbers it had never had acknowledged. An
    ack-eliciting one among them took the connection's delayed ACK timer down
    with it, so it was never acknowledged at all and the peer abandoned the path
    ID a disconnect timeout later.

--*/

#include "main.h"
#ifdef QUIC_CLOG
#include "AckTrackerTest.cpp.clog.h"
#endif

//
// Declared here rather than in loss_detection.h, which is not wrapped in
// extern "C": nothing outside loss_detection.c calls it, and this test does
// not need it to be.
//
extern "C" {
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicLossDetectionOnAckFrameAcked(
    _In_ QUIC_PATHID* LossPathID,
    _In_ QUIC_ENCRYPT_LEVEL EncryptLevel,
    _In_ const QUIC_SENT_FRAME_METADATA* Frame
    );
}

//
// Two path IDs of a multipath connection, each with a 1-RTT packet number
// space, both in the connection's path ID set so that the connection-wide ACK
// state (QuicSendHasAckElicitingPacketsToAcknowledge) counts them the way it
// does in a real connection.
//
// Path ID 0 is the one opened first and its numbers are far ahead; path ID 2
// opened later, and in #267 it was the one that carried the packet and lost its
// own ACK. The numbers are the ones from that trace.
//
class AckTrackerTest : public ::testing::Test {
protected:
    static const uint32_t AheadId = 0;
    static const uint32_t CarrierId = 2;

    //
    // The largest packet number path ID 0's ACK frame acknowledged, and the one
    // path ID 2's did, as they went out together in packet 236.
    //
    static const uint64_t AheadLargest = 274;
    static const uint64_t CarrierLargest = 59;

    //
    // An ack-eliciting packet that arrived on path ID 2 after that packet was
    // sent and before it was acknowledged. This is the one that went missing.
    //
    static const uint64_t CarrierPending = 60;

    QUIC_CONNECTION Connection{};
    QUIC_PATHID AheadPathID{};
    QUIC_PATHID CarrierPathID{};
    QUIC_PACKET_SPACE AheadSpace{};
    QUIC_PACKET_SPACE CarrierSpace{};

    void SetUp() override
    {
        Connection.State.MultipathNegotiated = TRUE;

        //
        // No timer is scheduled as far as QuicConnTimerCancel is concerned. It
        // recomputes the earliest expiration otherwise, and reaches the timer
        // wheel through a worker this connection does not have. The delayed ACK
        // timer's own flag is set below instead, which is the state the cancel
        // path actually reads.
        //
        Connection.EarliestExpirationTime = UINT64_MAX;
        for (uint32_t i = 0; i < QUIC_CONN_TIMER_COUNT; ++i) {
            Connection.ExpirationTimes[i] = UINT64_MAX;
        }

        //
        // The set is built here rather than through QuicPathIDSetInitialize and
        // QuicPathIDSetInsertPathID: pathid_set.h is not wrapped in extern "C",
        // so its functions are not callable from this test. What those two do
        // to a set with more than one path id in it is the three lines below
        // plus the insertions in InitializePathID.
        //
        CxPlatDispatchRwLockInitialize(&Connection.PathIDs.RwLock);
        ASSERT_TRUE(
            CxPlatHashtableInitialize(
                &Connection.PathIDs.HASH.Table, CXPLAT_HASH_MIN_SIZE));
        Connection.PathIDs.Flags.HashTableInitialized = TRUE;
        Connection.PathIDs.PeerMaxPathID = CarrierId + 1;

        InitializePathID(AheadPathID, AheadSpace, AheadId);
        InitializePathID(CarrierPathID, CarrierSpace, CarrierId);

        //
        // One more than the largest ID in the set, so that a lookup for a path
        // ID between them is a closed path id rather than one the connection
        // was never allowed to open.
        //
        Connection.PathIDs.TotalPathIDCount = CarrierId + 1;

        //
        // What the two ACK frames in packet 236 had acknowledged: everything up
        // to each tracker's own largest. Put into the ranges directly rather
        // than through QuicAckTrackerAckPacket, which is the receive path and
        // arms the delayed ACK timer for real -- see below.
        //
        AddPacketsToAck(AheadSpace, AheadLargest);
        AddPacketsToAck(CarrierSpace, CarrierLargest);

        //
        // Then PN 60 arrived on path ID 2, ack-eliciting, and the delayed ACK
        // timer started. That is the state the bug destroyed, and the two lines
        // of it that matter are set here: the real path to them runs through
        // QuicConnTimerSet, which wants the worker this connection has not got.
        //
        ASSERT_TRUE(
            QuicRangeAddValue(
                &CarrierSpace.AckTracker.PacketNumbersToAck, CarrierPending));
        CarrierSpace.AckTracker.AckElicitingPacketsToAcknowledge = 1;
        Connection.Send.DelayedAckTimerActive = TRUE;
    }

    void TearDown() override
    {
        RemovePathID(AheadPathID);
        RemovePathID(CarrierPathID);
        CxPlatHashtableUninitialize(Connection.PathIDs.HASH.Table);
        CxPlatDispatchRwLockUninitialize(&Connection.PathIDs.RwLock);

        QuicAckTrackerUninitialize(&AheadSpace.AckTracker);
        QuicAckTrackerUninitialize(&CarrierSpace.AckTracker);
    }

    void InitializePathID(QUIC_PATHID& PathID, QUIC_PACKET_SPACE& Space, uint32_t Id)
    {
        PathID.Connection = &Connection;
        PathID.ID = Id;

        //
        // Parked high enough that the releases in the code under test cannot
        // free a path id the fixture owns, as PathTest does.
        //
        PathID.RefCount = 1000;
#if DEBUG
        for (uint32_t i = 0; i < QUIC_PATHID_REF_COUNT; ++i) {
            PathID.RefTypeCount[i] = 1000;
        }
#endif
        CxPlatListInitializeHead(&PathID.DestCids);

        Space.Connection = &Connection;
        Space.PathID = &PathID;
        Space.EncryptLevel = QUIC_ENCRYPT_LEVEL_1_RTT;
        QuicAckTrackerInitialize(&Space.AckTracker);
        PathID.Packets[QUIC_ENCRYPT_LEVEL_1_RTT] = &Space;

        PathID.Flags.InPathIDTable = TRUE;
        CxPlatHashtableInsert(
            Connection.PathIDs.HASH.Table, &PathID.TableEntry, PathID.ID, NULL);
        Connection.PathIDs.CurrentPathIDCount++;
    }

    void RemovePathID(QUIC_PATHID& PathID)
    {
        CxPlatHashtableRemove(
            Connection.PathIDs.HASH.Table, &PathID.TableEntry, NULL);
        Connection.PathIDs.CurrentPathIDCount--;
    }

    void AddPacketsToAck(QUIC_PACKET_SPACE& Space, uint64_t Largest)
    {
        BOOLEAN RangeUpdated = FALSE;
        ASSERT_NE(
            nullptr,
            QuicRangeAddRange(
                &Space.AckTracker.PacketNumbersToAck, 0, Largest + 1, &RangeUpdated));
    }

    //
    // An acknowledged ACK frame as QuicAckTrackerAckFrameEncode recorded it.
    //
    static QUIC_SENT_FRAME_METADATA AckFrame(uint32_t PathId, uint64_t Largest)
    {
        QUIC_SENT_FRAME_METADATA Frame{};
        Frame.Type = QUIC_FRAME_ACK;
        Frame.ACK.PathID = PathId;
        Frame.ACK.LargestAckedPacketNumber = Largest;
        return Frame;
    }

    //
    // Whether the tracker still has this packet number queued to acknowledge.
    // QuicRangeGetRange says so by refusing a value it does not hold.
    //
    static bool HasPacketToAck(QUIC_PACKET_SPACE& Space, uint64_t PacketNumber)
    {
        uint64_t Count = 0;
        BOOLEAN IsLastRange = FALSE;
        return QuicRangeGetRange(
            &Space.AckTracker.PacketNumbersToAck,
            PacketNumber,
            &Count,
            &IsLastRange) != FALSE;
    }
};

//
// The #267 case. Packet 236 went out on path ID 2 carrying path ID 0's ACK as
// well, and path ID 0 was 200-odd packets ahead. Acknowledging it must not
// touch what path ID 2 still has to acknowledge.
//
TEST_F(AckTrackerTest, AnotherPathIdsFrameLeavesTheCarrierAlone)
{
    const QUIC_SENT_FRAME_METADATA Frame = AckFrame(AheadId, AheadLargest);
    QuicLossDetectionOnAckFrameAcked(
        &CarrierPathID, QUIC_ENCRYPT_LEVEL_1_RTT, &Frame);

    EXPECT_TRUE(HasPacketToAck(CarrierSpace, CarrierPending));
    EXPECT_EQ(1u, CarrierSpace.AckTracker.AckElicitingPacketsToAcknowledge);
    EXPECT_TRUE(Connection.Send.DelayedAckTimerActive);

    //
    // And it did reach the tracker it was for.
    //
    EXPECT_FALSE(HasPacketToAck(AheadSpace, AheadLargest));
    EXPECT_FALSE(QuicAckTrackerHasPacketsToAck(&AheadSpace.AckTracker));
}

//
// The same packet's other frame, which was for the path ID that carried it.
// This one is supposed to raise that tracker's floor, and did so before the
// fix as well -- a fix that stopped applying anything would pass the test above
// and fail this one.
//
TEST_F(AckTrackerTest, TheCarriersOwnFrameStillAppliesToIt)
{
    const QUIC_SENT_FRAME_METADATA Frame = AckFrame(CarrierId, CarrierLargest);
    QuicLossDetectionOnAckFrameAcked(
        &CarrierPathID, QUIC_ENCRYPT_LEVEL_1_RTT, &Frame);

    //
    // Everything it acknowledged is gone, and PN 60, which arrived after it was
    // written, is not.
    //
    EXPECT_FALSE(HasPacketToAck(CarrierSpace, CarrierLargest));
    EXPECT_TRUE(HasPacketToAck(CarrierSpace, CarrierPending));
    EXPECT_EQ(1u, CarrierSpace.AckTracker.AckElicitingPacketsToAcknowledge);
    EXPECT_TRUE(Connection.Send.DelayedAckTimerActive);

    //
    // The other path ID's tracker is not the one this frame was about.
    //
    EXPECT_TRUE(HasPacketToAck(AheadSpace, AheadLargest));
}

//
// A frame for a path ID that has been closed since it was written. There is no
// tracker left to update, and no reason to fall back on the carrier's.
//
TEST_F(AckTrackerTest, AClosedPathIdsFrameChangesNothing)
{
    const QUIC_SENT_FRAME_METADATA Frame = AckFrame(CarrierId - 1, AheadLargest);
    QuicLossDetectionOnAckFrameAcked(
        &CarrierPathID, QUIC_ENCRYPT_LEVEL_1_RTT, &Frame);

    EXPECT_TRUE(HasPacketToAck(CarrierSpace, CarrierPending));
    EXPECT_TRUE(HasPacketToAck(CarrierSpace, CarrierLargest));
    EXPECT_EQ(1u, CarrierSpace.AckTracker.AckElicitingPacketsToAcknowledge);
    EXPECT_TRUE(Connection.Send.DelayedAckTimerActive);
    EXPECT_TRUE(HasPacketToAck(AheadSpace, AheadLargest));
}

//
// A frame for a path ID that has no packet number space at this encryption
// level. The array has holes in it -- only path ID 0 is ever given the
// handshake levels, and it gives them back when those keys are discarded -- so
// the entry is read before it is followed. The hole is made here by clearing
// the entry, which is not how a live path ID loses its 1-RTT space; what is
// being checked is that nothing is applied when there is nowhere to apply it.
//
TEST_F(AckTrackerTest, AFrameForADiscardedPacketSpaceChangesNothing)
{
    AheadPathID.Packets[QUIC_ENCRYPT_LEVEL_1_RTT] = nullptr;

    const QUIC_SENT_FRAME_METADATA Frame = AckFrame(AheadId, AheadLargest);
    QuicLossDetectionOnAckFrameAcked(
        &CarrierPathID, QUIC_ENCRYPT_LEVEL_1_RTT, &Frame);

    EXPECT_TRUE(HasPacketToAck(CarrierSpace, CarrierPending));
    EXPECT_EQ(1u, CarrierSpace.AckTracker.AckElicitingPacketsToAcknowledge);
    EXPECT_TRUE(Connection.Send.DelayedAckTimerActive);
    EXPECT_TRUE(HasPacketToAck(AheadSpace, AheadLargest));
}

//
// A frame for a path ID above PeerMaxPathID. That limit bounds the path IDs
// this end opens; the ones the peer opens are bounded by the MaxPathID this end
// advertised, so a peer that advertises the smaller of the two leaves path IDs
// in the set that are above it. Resolving one of those through
// QuicPathIDSetGetPathIDForLocal, as the other path-ID-bearing frames do, would
// call it a violation and close the connection.
//
// Arranged the other way around from the tests above -- a packet on path ID 0
// carrying path ID 2's ACK -- because it is the path ID being looked up that
// has to be the high one.
//
TEST_F(AckTrackerTest, APathIdAboveThePeersLimitIsStillFound)
{
    Connection.PathIDs.PeerMaxPathID = 0;

    const QUIC_SENT_FRAME_METADATA Frame = AckFrame(CarrierId, CarrierLargest);
    QuicLossDetectionOnAckFrameAcked(
        &AheadPathID, QUIC_ENCRYPT_LEVEL_1_RTT, &Frame);

    EXPECT_FALSE(HasPacketToAck(CarrierSpace, CarrierLargest));
    EXPECT_TRUE(HasPacketToAck(CarrierSpace, CarrierPending));
    EXPECT_TRUE(HasPacketToAck(AheadSpace, AheadLargest));
    EXPECT_TRUE(Connection.Send.DelayedAckTimerActive);
    EXPECT_FALSE(Connection.State.ClosedLocally);
}
