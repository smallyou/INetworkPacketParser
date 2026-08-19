//
//  IPUDPSegment.m
//  INetworkPacketParser
//
//  Created by smallyou on 2019/3/12.
//

#ifndef __IPUDPSegment_Header_
#define __IPUDPSegment_Header_

#define kUDPHeaderSize 8

#include <netinet/udp.h>

#import "IPUDPSegment.h"
#import "IPConstant.h"

#endif

@interface IPUDPSegment ()

@property (nonatomic, strong) NSData *rawData;
@property (nonatomic, strong) IPUDPHeader *header;
@property (nonatomic, strong) NSData *payload;

@end

@implementation IPUDPSegment

- (instancetype)initWithRawData:(NSData *)rawData {
    if (self = [super init]) {
        self.rawData = rawData;
        
        // auto parse
        NSError *error = nil;
        BOOL flag = [self parse:&error];
        if (!flag) {
            NSLog(@"UDP segment parse error: %@", error);
        }
    }
    return self;
}

- (instancetype)initWithHeader:(IPUDPHeader *)header payload:(NSData *)payload {
    if (self = [super init]) {
        self.header = header;
        self.payload = payload ?: [NSData data];
    }
    return self;
}

- (void)updateHeader:(IPUDPHeader *)header {
    self.header = header;
}

- (void)updatePayload:(NSData *)payload {
    self.payload = payload ?: [NSData data];
}

- (BOOL)parse:(NSError **)error {
    
    NSData *data = self.rawData;
    const Byte *bytes = (Byte *)data.bytes;
    if (data == nil || bytes == NULL) {
        NSError *err = [NSError errorWithDomain:IPErrorDomainName code:IPErrorCodeFormatError userInfo:@{NSLocalizedDescriptionKey:@"UDP rawdata is not exist"}];
        if (error != NULL) {
            *error = err;
        }
        return NO;
    }
    
    if (data.length < kUDPHeaderSize) {
        NSError *err = [NSError errorWithDomain:IPErrorDomainName code:IPErrorCodeFormatError userInfo:@{NSLocalizedDescriptionKey:@"UDP rawdata length is less than 8 bytes"}];
        if (error != NULL) {
            *error = err;
        }
        return NO;
    }
    
    // parse header
    struct udphdr header;
    memcpy(&header, bytes, kUDPHeaderSize);
    
    NSInteger sourcePort = ntohs(header.uh_sport);
    NSInteger destPort   = ntohs(header.uh_dport);
    
    IPUDPHeader *udpHeader = [[IPUDPHeader alloc] init];
    udpHeader.sourcePort = sourcePort;
    udpHeader.destPort   = destPort;
    udpHeader.length     = ntohs(header.uh_ulen);
    udpHeader.checksum   = ntohs(header.uh_sum);
    if (udpHeader.length < kUDPHeaderSize || udpHeader.length > data.length) {
        NSError *err = [NSError errorWithDomain:IPErrorDomainName code:IPErrorCodeFormatError userInfo:@{NSLocalizedDescriptionKey:@"UDP length field is invalid"}];
        if (error != NULL) {
            *error = err;
        }
        return NO;
    }
    
    // parse payload
    NSData *payload = [data subdataWithRange:NSMakeRange(kUDPHeaderSize, udpHeader.length - kUDPHeaderSize)];
    
    // assign
    self.header  = udpHeader;
    self.payload = payload;
    
    return YES;
}

- (NSData *)toRawData {
    if (self.header == nil) {
        return [NSData data];
    }

    NSData *payload = self.payload ?: [NSData data];
    NSUInteger totalLength = kUDPHeaderSize + payload.length;
    if (totalLength > UINT16_MAX) {
        return [NSData data];
    }
    self.header.length = totalLength;

    uint8_t bytes[kUDPHeaderSize] = {0};
    uint16_t value = htons((uint16_t)self.header.sourcePort);
    memcpy(bytes, &value, sizeof(value));
    value = htons((uint16_t)self.header.destPort);
    memcpy(bytes + 2, &value, sizeof(value));
    value = htons((uint16_t)totalLength);
    memcpy(bytes + 4, &value, sizeof(value));
    value = htons((uint16_t)self.header.checksum);
    memcpy(bytes + 6, &value, sizeof(value));

    NSMutableData *data = [NSMutableData dataWithBytes:bytes length:sizeof(bytes)];
    [data appendData:payload];
    return [NSData dataWithData:data];
}

@end


@implementation IPUDPHeader


@end
