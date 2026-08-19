//
//  INetworkPacketParserTests.m
//  INetworkPacketParserTests
//
//  Created by smallyou on 03/12/2019.
//

@import XCTest;
@import INetworkPacketParser;

@interface Tests : XCTestCase
@end

@implementation Tests

- (void)testUDPSegmentConstructionRoundTrip {
    IPUDPHeader *header = [[IPUDPHeader alloc] init];
    header.sourcePort = 5353;
    header.destPort = 53;
    header.checksum = 0x1234;
    NSData *payload = [@"custom application payload" dataUsingEncoding:NSUTF8StringEncoding];

    IPUDPSegment *segment = [[IPUDPSegment alloc] initWithHeader:header payload:payload];
    NSData *rawData = [segment toRawData];
    IPUDPSegment *parsed = [[IPUDPSegment alloc] initWithRawData:rawData];

    XCTAssertEqual(parsed.header.sourcePort, 5353);
    XCTAssertEqual(parsed.header.destPort, 53);
    XCTAssertEqual(parsed.header.length, 8 + payload.length);
    XCTAssertEqual(parsed.header.checksum, 0x1234);
    XCTAssertEqualObjects(parsed.payload, payload);
}

- (void)testTCPSegmentConstructionRoundTripWithOptions {
    IPTCPHeader *header = [[IPTCPHeader alloc] init];
    header.sourcePort = 443;
    header.destPort = 49152;
    header.seqNumber = 0x12345678;
    header.ackNumber = 0x01020304;
    header.ACK = YES;
    header.PSH = YES;
    header.windowSize = 65535;
    header.checksum = 0xABCD;
    uint8_t optionBytes[] = {2, 4, 0x05, 0xB4};
    NSData *options = [NSData dataWithBytes:optionBytes length:sizeof(optionBytes)];
    NSData *payload = [@"GET / HTTP/1.1\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];

    IPTCPSegment *segment = [[IPTCPSegment alloc] initWithHeader:header options:options payload:payload];
    NSData *rawData = [segment toRawData];
    IPTCPSegment *parsed = [[IPTCPSegment alloc] initWithRawData:rawData];

    XCTAssertEqual(parsed.header.sourcePort, 443);
    XCTAssertEqual(parsed.header.destPort, 49152);
    XCTAssertEqual(parsed.header.seqNumber, 0x12345678);
    XCTAssertEqual(parsed.header.ackNumber, 0x01020304);
    XCTAssertEqual(parsed.header.dataOffset, 24);
    XCTAssertTrue(parsed.header.ACK);
    XCTAssertTrue(parsed.header.PSH);
    XCTAssertEqualObjects(parsed.options, options);
    XCTAssertEqualObjects(parsed.payload, payload);
}

- (void)testDNSQueryConstructionRoundTrip {
    IPDNSHeader *header = [[IPDNSHeader alloc] init];
    header.xid = 0x6378;
    header.recursionDesired = YES;

    IPDNSQuery *query = [[IPDNSQuery alloc] init];
    query.domainName = @"www.example.com";
    query.dnsType = IPDNSTypeA;
    query.dnsClass = IPDNSClassInternet;

    IPDNSMessage *message = [[IPDNSMessage alloc] initWithHeader:header query:query];
    NSData *rawData = [message toRawData];
    IPDNSMessage *parsed = [[IPDNSMessage alloc] initWithRawData:rawData];

    XCTAssertGreaterThan(rawData.length, 12u);
    XCTAssertEqual(parsed.dnsHeader.xid, 0x6378);
    XCTAssertEqual(parsed.dnsHeader.qrType, DNSMessageTypeQuery);
    XCTAssertEqual(parsed.dnsHeader.questionCount, 1);
    XCTAssertEqual(parsed.dnsHeader.answerRecordCount, 0);
    XCTAssertEqualObjects(parsed.dnsQuery.domainName, @"www.example.com.");
    XCTAssertEqual(parsed.dnsQuery.dnsType, IPDNSTypeA);
}

- (void)testDNSResponseConstructionRoundTrip {
    IPDNSHeader *header = [[IPDNSHeader alloc] init];
    header.xid = 0x6378;
    header.recursionDesired = YES;
    header.recursionAvailable = YES;

    IPDNSQuery *query = [[IPDNSQuery alloc] init];
    query.domainName = @"www.example.com";
    query.dnsType = IPDNSTypeA;
    query.dnsClass = IPDNSClassInternet;

    IPDNSAnswer *alias = [[IPDNSAnswer alloc] init];
    alias.domainName = @"www.example.com";
    alias.dnsType = IPDNSTypeCNAME;
    alias.dnsClass = IPDNSClassInternet;
    alias.ttl = 300;
    alias.data = @"example.com";

    IPDNSAnswer *address = [[IPDNSAnswer alloc] init];
    address.domainName = @"example.com";
    address.dnsType = IPDNSTypeA;
    address.dnsClass = IPDNSClassInternet;
    address.ttl = 300;
    address.data = @"93.184.216.34";

    IPDNSMessage *message = [[IPDNSMessage alloc] initWithHeader:header
                                                           query:query
                                                         answers:@[alias, address]];
    NSData *rawData = [message toRawData];
    IPDNSMessage *parsed = [[IPDNSMessage alloc] initWithRawData:rawData];

    XCTAssertGreaterThan(rawData.length, 12u);
    XCTAssertEqual(parsed.dnsHeader.qrType, DNSMessageTypeReply);
    XCTAssertEqual(parsed.dnsHeader.answerRecordCount, 2);
    XCTAssertEqualObjects(parsed.dnsAnswers[0].domainName, @"www.example.com");
    XCTAssertEqualObjects(parsed.dnsAnswers[0].data, @"example.com");
    XCTAssertEqualObjects(parsed.dnsAnswers[1].data, @"93.184.216.34");
}

- (void)testIPv4ConstructionRoundTrip {
    IPUDPHeader *udpHeader = [[IPUDPHeader alloc] init];
    udpHeader.sourcePort = 10000;
    udpHeader.destPort = 20000;
    NSData *applicationData = [@"binary-safe payload" dataUsingEncoding:NSUTF8StringEncoding];
    IPUDPSegment *udp = [[IPUDPSegment alloc] initWithHeader:udpHeader payload:applicationData];

    IPHeader *ipHeader = [[IPHeader alloc] init];
    ipHeader.version = iPv4;
    ipHeader.identification = 42;
    ipHeader.TTL = 64;
    ipHeader.transportProtocol = UDP;
    ipHeader.sourceAddress = @"192.0.2.1";
    ipHeader.destinationAddress = @"198.51.100.2";

    IPPacket *packet = [[IPPacket alloc] initWithHeader:ipHeader payload:[udp toRawData]];
    NSData *rawData = [packet toRawData];
    IPPacket *parsedPacket = [[IPPacket alloc] initWithRawData:rawData];
    IPUDPSegment *parsedUDP = [[IPUDPSegment alloc] initWithRawData:parsedPacket.payload];

    XCTAssertEqual(parsedPacket.header.version, iPv4);
    XCTAssertEqual(parsedPacket.header.headerLength, 20);
    XCTAssertEqual(parsedPacket.header.totalLength, rawData.length);
    XCTAssertNotEqual(parsedPacket.header.headerChecksum, 0);
    XCTAssertEqualObjects(parsedPacket.header.sourceAddress, @"192.0.2.1");
    XCTAssertEqualObjects(parsedPacket.header.destinationAddress, @"198.51.100.2");
    XCTAssertEqualObjects(parsedUDP.payload, applicationData);
}

@end
