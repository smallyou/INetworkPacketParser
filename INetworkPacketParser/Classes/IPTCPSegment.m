//
//  IPTCPSegment.m
//  INetworkPacketParser
//
//  Created by smallyou on 2019/3/12.
//

#ifndef __IPTCPSegment_Header_
#define __IPTCPSegment_Header_

#define kTCPHeaderSize 20

#include <netinet/tcp.h>

#import "IPTCPSegment.h"
#import "IPConstant.h"

#endif

@interface IPTCPSegment ()

@property (nonatomic, strong) NSData *rawData;
@property (nonatomic, strong) IPTCPHeader *header;
@property (nonatomic, strong) NSData *options;
@property (nonatomic, strong) NSData *payload;

@end

@implementation IPTCPSegment

- (instancetype)initWithRawData:(NSData *)rawData {
    if (self = [super init]) {
        self.rawData = rawData;
        
        NSError *error = nil;
        BOOL flag = [self parse:&error];
        if (!flag) {
            NSLog(@"parse tcp segment error %@", error);
        }
    }
    return self;
}

- (instancetype)initWithHeader:(IPTCPHeader *)header payload:(NSData *)payload {
    return [self initWithHeader:header options:[NSData data] payload:payload];
}

- (instancetype)initWithHeader:(IPTCPHeader *)header options:(NSData *)options payload:(NSData *)payload {
    if (self = [super init]) {
        self.header = header;
        self.options = options ?: [NSData data];
        self.payload = payload ?: [NSData data];
    }
    return self;
}

- (void)updateHeader:(IPTCPHeader *)header {
    self.header = header;
}

- (void)updateOptions:(NSData *)options {
    self.options = options ?: [NSData data];
}

- (void)updatePayload:(NSData *)payload {
    self.payload = payload ?: [NSData data];
}

- (BOOL)parse:(NSError **)error {
    NSData *data = self.rawData;
    const Byte *bytes = (Byte *)data.bytes;
    if (data == nil || bytes == NULL) {
        NSError *err = [NSError errorWithDomain:IPErrorDomainName code:IPErrorCodeFormatError userInfo:@{NSLocalizedDescriptionKey:@"TCP rawdata is not exist"}];
        if (error != NULL) {
            *error = err;
        }
        return NO;
    }
    
    if (data.length < kTCPHeaderSize) {
        NSError *err = [NSError errorWithDomain:IPErrorDomainName code:IPErrorCodeFormatError userInfo:@{NSLocalizedDescriptionKey:@"TCP rawdata length is less than 20 bytes"}];
        if (error != NULL) {
            *error = err;
        }
        return NO;
    }
    
    struct tcphdr header;
    memcpy(&header, bytes, kTCPHeaderSize);
    NSInteger sourcePort = ntohs(header.th_sport);
    NSInteger destPort = ntohs(header.th_dport);
    
    IPTCPHeader *tcpHeadr = [[IPTCPHeader alloc] init];
    tcpHeadr.sourcePort = sourcePort;
    tcpHeadr.destPort   = destPort;
    tcpHeadr.seqNumber  = NTOHL(header.th_seq);
    tcpHeadr.ackNumber  = NTOHL(header.th_ack);
    tcpHeadr.dataOffset = header.th_off * 4;
    if (tcpHeadr.dataOffset < kTCPHeaderSize || tcpHeadr.dataOffset > data.length) {
        NSError *err = [NSError errorWithDomain:IPErrorDomainName code:IPErrorCodeFormatError userInfo:@{NSLocalizedDescriptionKey:@"TCP header data offset is invalid"}];
        if (error != NULL) {
            *error = err;
        }
        return NO;
    }
    tcpHeadr.reserved   = (bytes[12] >> 1) & 0x07;
    tcpHeadr.NS         = (bytes[12] & 0x01) != 0;
    tcpHeadr.CWR        = header.th_flags & TH_CWR;
    tcpHeadr.FIN        = header.th_flags & TH_FIN;
    tcpHeadr.SYN        = header.th_flags & TH_SYN;
    tcpHeadr.RST        = header.th_flags & TH_RST;
    tcpHeadr.PSH        = header.th_flags & TH_PUSH;
    tcpHeadr.ACK        = header.th_flags & TH_ACK;
    tcpHeadr.URG        = header.th_flags & TH_URG;
    tcpHeadr.ECE        = header.th_flags & TH_ECE;
    tcpHeadr.windowSize = ntohs(header.th_win);
    tcpHeadr.checksum = ntohs(header.th_sum);
    tcpHeadr.urgentPointer = ntohs(header.th_urp);
    
    NSInteger optionsLength = tcpHeadr.dataOffset - kTCPHeaderSize;
    NSData *options = [data subdataWithRange:NSMakeRange(kTCPHeaderSize, optionsLength)];
    NSData *payload = [data subdataWithRange:NSMakeRange(tcpHeadr.dataOffset, data.length - tcpHeadr.dataOffset)];
    
    self.header = tcpHeadr;
    self.options = options;
    self.payload = payload;
    
    return YES;
}

- (NSData *)toRawData {
    if (self.header == nil) {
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

    NSUInteger headerLength = kTCPHeaderSize + options.length;
    self.header.dataOffset = headerLength;

    uint8_t bytes[kTCPHeaderSize] = {0};
    uint16_t value16 = htons((uint16_t)self.header.sourcePort);
    memcpy(bytes, &value16, sizeof(value16));
    value16 = htons((uint16_t)self.header.destPort);
    memcpy(bytes + 2, &value16, sizeof(value16));

    uint32_t value32 = htonl((uint32_t)self.header.seqNumber);
    memcpy(bytes + 4, &value32, sizeof(value32));
    value32 = htonl((uint32_t)self.header.ackNumber);
    memcpy(bytes + 8, &value32, sizeof(value32));

    bytes[12] = (uint8_t)(((headerLength / 4) << 4) |
                          ((self.header.reserved & 0x07) << 1) |
                          (self.header.NS ? 1 : 0));
    bytes[13] = (uint8_t)((self.header.CWR ? TH_CWR : 0) |
                          (self.header.ECE ? TH_ECE : 0) |
                          (self.header.URG ? TH_URG : 0) |
                          (self.header.ACK ? TH_ACK : 0) |
                          (self.header.PSH ? TH_PUSH : 0) |
                          (self.header.RST ? TH_RST : 0) |
                          (self.header.SYN ? TH_SYN : 0) |
                          (self.header.FIN ? TH_FIN : 0));

    value16 = htons((uint16_t)self.header.windowSize);
    memcpy(bytes + 14, &value16, sizeof(value16));
    value16 = htons((uint16_t)self.header.checksum);
    memcpy(bytes + 16, &value16, sizeof(value16));
    value16 = htons((uint16_t)self.header.urgentPointer);
    memcpy(bytes + 18, &value16, sizeof(value16));

    NSMutableData *data = [NSMutableData dataWithBytes:bytes length:sizeof(bytes)];
    [data appendData:options];
    [data appendData:self.payload ?: [NSData data]];
    return [NSData dataWithData:data];
}

@end

@implementation IPTCPHeader

@end
