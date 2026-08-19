//
//  IPPacket.m
//  INetworkPacketParser
//
//  Created by smallyou on 2019/3/12.
//

#import "IPPacket.h"
#import "IPConstant.h"

#include <arpa/inet.h>

static const NSUInteger kIPMinimumHeaderLength = 20;

static uint16_t IPPacketReadUInt16(const uint8_t *bytes) {
    uint16_t value = 0;
    memcpy(&value, bytes, sizeof(value));
    return ntohs(value);
}

static void IPPacketWriteUInt16(uint8_t *bytes, uint16_t value) {
    uint16_t networkValue = htons(value);
    memcpy(bytes, &networkValue, sizeof(networkValue));
}

static uint16_t IPPacketHeaderChecksum(const uint8_t *bytes, NSUInteger length) {
    uint32_t sum = 0;
    for (NSUInteger index = 0; index + 1 < length; index += 2) {
        sum += ((uint16_t)bytes[index] << 8) | bytes[index + 1];
    }
    if (length % 2 != 0) {
        sum += (uint16_t)bytes[length - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

@interface IPPacket ()

@property (nonatomic, strong) NSData *rawData;
@property (nonatomic, strong) IPHeader *header;
@property (nonatomic, strong) NSData *options;
@property (nonatomic, strong) NSData *payload;

@end

@implementation IPPacket

- (instancetype)initWithRawData:(NSData *)rawData {
    if (self = [super init]) {
        self.rawData = rawData;
        NSError *error = nil;
        if (![self parse:&error]) {
            NSLog(@"IP packet parse error: %@", error);
        }
    }
    return self;
}

- (instancetype)initWithHeader:(IPHeader *)header payload:(NSData *)payload {
    return [self initWithHeader:header options:[NSData data] payload:payload];
}

- (instancetype)initWithHeader:(IPHeader *)header options:(NSData *)options payload:(NSData *)payload {
    if (self = [super init]) {
        self.header = header;
        self.options = options ?: [NSData data];
        self.payload = payload ?: [NSData data];
    }
    return self;
}

- (void)updateHeader:(IPHeader *)header {
    self.header = header;
}

- (void)updateOptions:(NSData *)options {
    self.options = options ?: [NSData data];
}

- (void)updatePayload:(NSData *)payload {
    self.payload = payload ?: [NSData data];
}

- (BOOL)parse:(NSError **)error {
    if (self.rawData.length < kIPMinimumHeaderLength) {
        return [self setError:error
                         code:IPErrorCodeFormatError
                  description:@"IPv4 packet is shorter than its minimum header"];
    }

    const uint8_t *bytes = self.rawData.bytes;
    uint8_t version = (bytes[0] >> 4) & 0x0F;
    if (version != iPv4) {
        return [self setError:error
                         code:IPErrorCodeUnsupport
                  description:@"Only IPv4 packets are supported"];
    }

    NSUInteger headerLength = (bytes[0] & 0x0F) * 4;
    if (headerLength < kIPMinimumHeaderLength || headerLength > self.rawData.length) {
        return [self setError:error
                         code:IPErrorCodeFormatError
                  description:@"IPv4 header length is invalid"];
    }

    NSUInteger totalLength = IPPacketReadUInt16(bytes + 2);
    if (totalLength < headerLength || totalLength > self.rawData.length) {
        return [self setError:error
                         code:IPErrorCodeFormatError
                  description:@"IPv4 total length is invalid"];
    }

    char source[INET_ADDRSTRLEN] = {0};
    char destination[INET_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET, bytes + 12, source, sizeof(source)) == NULL ||
        inet_ntop(AF_INET, bytes + 16, destination, sizeof(destination)) == NULL) {
        return [self setError:error
                         code:IPErrorCodeFormatError
                  description:@"IPv4 address is invalid"];
    }

    IPHeader *header = [[IPHeader alloc] init];
    header.version = iPv4;
    header.headerLength = (UInt8)headerLength;
    header.tos = bytes[1];
    header.totalLength = (UInt16)totalLength;
    header.identification = IPPacketReadUInt16(bytes + 4);
    header.offset = IPPacketReadUInt16(bytes + 6);
    header.TTL = bytes[8];
    header.transportProtocol = (TransportProtocol)bytes[9];
    header.headerChecksum = IPPacketReadUInt16(bytes + 10);
    header.sourceAddress = [NSString stringWithUTF8String:source];
    header.destinationAddress = [NSString stringWithUTF8String:destination];

    self.header = header;
    self.options = [self.rawData subdataWithRange:NSMakeRange(kIPMinimumHeaderLength,
                                                              headerLength - kIPMinimumHeaderLength)];
    self.payload = [self.rawData subdataWithRange:NSMakeRange(headerLength, totalLength - headerLength)];
    return YES;
}

- (NSData *)toRawData {
    if (self.header == nil || self.header.version == iPv6) {
        return [NSData data];
    }

    NSMutableData *options = [NSMutableData dataWithData:self.options ?: [NSData data]];
    while (options.length % 4 != 0) {
        uint8_t padding = 0;
        [options appendBytes:&padding length:1];
    }
    if (options.length > 40) {
        [options setLength:40];
    }

    NSData *payload = self.payload ?: [NSData data];
    NSUInteger headerLength = kIPMinimumHeaderLength + options.length;
    NSUInteger totalLength = headerLength + payload.length;
    if (totalLength > UINT16_MAX) {
        return [NSData data];
    }

    uint8_t source[sizeof(struct in_addr)] = {0};
    uint8_t destination[sizeof(struct in_addr)] = {0};
    if (inet_pton(AF_INET, self.header.sourceAddress.UTF8String, source) != 1 ||
        inet_pton(AF_INET, self.header.destinationAddress.UTF8String, destination) != 1) {
        return [NSData data];
    }

    NSMutableData *headerData = [NSMutableData dataWithLength:headerLength];
    uint8_t *bytes = headerData.mutableBytes;
    bytes[0] = (uint8_t)((iPv4 << 4) | (headerLength / 4));
    bytes[1] = self.header.tos;
    IPPacketWriteUInt16(bytes + 2, (uint16_t)totalLength);
    IPPacketWriteUInt16(bytes + 4, self.header.identification);
    IPPacketWriteUInt16(bytes + 6, self.header.offset);
    bytes[8] = self.header.TTL;
    bytes[9] = (uint8_t)self.header.transportProtocol;
    memcpy(bytes + 12, source, sizeof(source));
    memcpy(bytes + 16, destination, sizeof(destination));
    if (options.length > 0) {
        memcpy(bytes + kIPMinimumHeaderLength, options.bytes, options.length);
    }

    uint16_t checksum = IPPacketHeaderChecksum(bytes, headerLength);
    IPPacketWriteUInt16(bytes + 10, checksum);

    self.header.version = iPv4;
    self.header.headerLength = (UInt8)headerLength;
    self.header.totalLength = (UInt16)totalLength;
    self.header.headerChecksum = checksum;

    NSMutableData *packetData = [NSMutableData dataWithData:headerData];
    [packetData appendData:payload];
    self.rawData = [packetData copy];
    return self.rawData;
}

- (BOOL)setError:(NSError **)error code:(IPErrorCode)code description:(NSString *)description {
    if (error != NULL) {
        *error = [NSError errorWithDomain:IPErrorDomainName
                                     code:code
                                 userInfo:@{NSLocalizedDescriptionKey: description}];
    }
    return NO;
}

- (NSString *)description {
    return [NSString stringWithFormat:@"<IPPacket %@ -> %@, protocol=%ld, length=%hu>",
            self.header.sourceAddress,
            self.header.destinationAddress,
            (long)self.header.transportProtocol,
            self.header.totalLength];
}

@end

@implementation IPHeader
@end
