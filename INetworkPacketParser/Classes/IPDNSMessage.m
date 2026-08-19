//
//  IPDNSMessage.m
//  INetworkPacketParser
//
//  Created by smallyou on 2019/3/12.
//

#import "IPDNSMessage.h"
#import "IPDNSProtocol.h"
#import "IPConstant.h"

#include <arpa/inet.h>

static const NSUInteger kIPDNSHeaderLength = 12;

static uint16_t IPDNSReadUInt16(const uint8_t *bytes) {
    uint16_t value = 0;
    memcpy(&value, bytes, sizeof(value));
    return ntohs(value);
}

static uint32_t IPDNSReadUInt32(const uint8_t *bytes) {
    uint32_t value = 0;
    memcpy(&value, bytes, sizeof(value));
    return ntohl(value);
}

static void IPDNSAppendUInt16(NSMutableData *data, uint16_t value) {
    uint16_t networkValue = htons(value);
    [data appendBytes:&networkValue length:sizeof(networkValue)];
}

static void IPDNSAppendUInt32(NSMutableData *data, uint32_t value) {
    uint32_t networkValue = htonl(value);
    [data appendBytes:&networkValue length:sizeof(networkValue)];
}

@interface IPDNSMessage ()

@property (nonatomic, strong) NSData *rawData;
@property (nonatomic, strong) IPDNSHeader *dnsHeader;
@property (nonatomic, strong) IPDNSQuery *dnsQuery;
@property (nonatomic, strong, nullable) NSArray<IPDNSAnswer *> *dnsAnswers;

@end

@implementation IPDNSMessage

- (instancetype)initWithRawData:(NSData *)rawData {
    if (self = [super init]) {
        self.rawData = rawData;
        NSError *error = nil;
        if (![self parse:&error]) {
            NSLog(@"DNS message parse error: %@", error);
        }
    }
    return self;
}

- (instancetype)initWithHeader:(IPDNSHeader *)header query:(IPDNSQuery *)query {
    if (self = [super init]) {
        self.dnsHeader = header;
        self.dnsHeader.qrType = DNSMessageTypeQuery;
        self.dnsQuery = query;
        self.dnsAnswers = @[];
    }
    return self;
}

- (instancetype)initWithHeader:(IPDNSHeader *)header
                          query:(IPDNSQuery *)query
                        answers:(NSArray<IPDNSAnswer *> *)answers {
    if (self = [super init]) {
        self.dnsHeader = header;
        self.dnsHeader.qrType = DNSMessageTypeReply;
        self.dnsQuery = query;
        self.dnsAnswers = [answers copy] ?: @[];
    }
    return self;
}

#pragma mark - Public updates

- (void)updateHeader:(IPDNSHeader *)header {
    self.dnsHeader = header;
}

- (void)updateQuery:(IPDNSQuery *)dnsQuery {
    self.dnsQuery = dnsQuery;
}

- (void)addAnswer:(IPDNSAnswer *)answer {
    if (answer == nil) {
        return;
    }
    NSMutableArray<IPDNSAnswer *> *answers = [NSMutableArray arrayWithArray:self.dnsAnswers ?: @[]];
    [answers addObject:answer];
    self.dnsAnswers = [answers copy];
    self.dnsHeader.answerRecordCount = self.dnsAnswers.count;
}

#pragma mark - Serialization

- (NSData *)toRawData {
    if (self.dnsHeader == nil) {
        return [NSData data];
    }

    self.dnsHeader.questionCount = self.dnsQuery == nil ? 0 : 1;
    self.dnsHeader.answerRecordCount = self.dnsAnswers.count;

    NSMutableData *data = [NSMutableData data];
    [self appendHeaderToData:data];

    NSMutableDictionary<NSString *, NSNumber *> *nameOffsets = [NSMutableDictionary dictionary];
    if (self.dnsQuery != nil && ![self appendQuery:self.dnsQuery toData:data nameOffsets:nameOffsets]) {
        return [NSData data];
    }

    for (IPDNSAnswer *answer in self.dnsAnswers ?: @[]) {
        if (![self appendAnswer:answer toData:data nameOffsets:nameOffsets]) {
            return [NSData data];
        }
    }

    self.rawData = [data copy];
    return self.rawData;
}

- (void)appendHeaderToData:(NSMutableData *)data {
    IPDNSAppendUInt16(data, (uint16_t)self.dnsHeader.xid);

    uint16_t flags = 0;
    flags |= ((uint16_t)self.dnsHeader.qrType & 0x01) << 15;
    flags |= ((uint16_t)self.dnsHeader.opType & 0x0F) << 11;
    flags |= (self.dnsHeader.authoritativeAnswer ? 1 : 0) << 10;
    flags |= (self.dnsHeader.truncation ? 1 : 0) << 9;
    flags |= (self.dnsHeader.recursionDesired ? 1 : 0) << 8;
    flags |= (self.dnsHeader.recursionAvailable ? 1 : 0) << 7;
    flags |= (self.dnsHeader.reservedZone ? 1 : 0) << 6;
    flags |= ((uint16_t)self.dnsHeader.responseCodeType & 0x0F);
    IPDNSAppendUInt16(data, flags);

    IPDNSAppendUInt16(data, (uint16_t)self.dnsHeader.questionCount);
    IPDNSAppendUInt16(data, (uint16_t)self.dnsHeader.answerRecordCount);
    IPDNSAppendUInt16(data, (uint16_t)self.dnsHeader.authorityRecordCount);
    IPDNSAppendUInt16(data, (uint16_t)self.dnsHeader.additionalRecordCount);
}

- (BOOL)appendQuery:(IPDNSQuery *)query
              toData:(NSMutableData *)data
         nameOffsets:(NSMutableDictionary<NSString *, NSNumber *> *)nameOffsets {
    if (![self appendDomainName:query.domainName toData:data nameOffsets:nameOffsets]) {
        return NO;
    }
    IPDNSAppendUInt16(data, (uint16_t)query.dnsType);
    IPDNSAppendUInt16(data, (uint16_t)query.dnsClass);
    return YES;
}

- (BOOL)appendAnswer:(IPDNSAnswer *)answer
               toData:(NSMutableData *)data
          nameOffsets:(NSMutableDictionary<NSString *, NSNumber *> *)nameOffsets {
    if (![self appendDomainName:answer.domainName toData:data nameOffsets:nameOffsets]) {
        return NO;
    }

    IPDNSAppendUInt16(data, (uint16_t)answer.dnsType);
    IPDNSAppendUInt16(data, (uint16_t)answer.dnsClass);
    IPDNSAppendUInt32(data, (uint32_t)answer.ttl);

    NSUInteger lengthPosition = data.length;
    IPDNSAppendUInt16(data, 0);
    NSUInteger rdataStart = data.length;

    if (![self appendRecordData:answer toData:data nameOffsets:nameOffsets]) {
        return NO;
    }

    NSUInteger recordLength = data.length - rdataStart;
    if (recordLength > UINT16_MAX) {
        return NO;
    }
    answer.dataLength = recordLength;
    uint16_t networkLength = htons((uint16_t)recordLength);
    [data replaceBytesInRange:NSMakeRange(lengthPosition, sizeof(networkLength)) withBytes:&networkLength];
    return YES;
}

- (BOOL)appendRecordData:(IPDNSAnswer *)answer
                   toData:(NSMutableData *)data
              nameOffsets:(NSMutableDictionary<NSString *, NSNumber *> *)nameOffsets {
    switch (answer.dnsType) {
        case IPDNSTypeA: {
            struct in_addr address;
            if (inet_pton(AF_INET, answer.data.UTF8String, &address) != 1) {
                return NO;
            }
            [data appendBytes:&address length:sizeof(address)];
            return YES;
        }
        case IPDNSTypeAAAA: {
            struct in6_addr address;
            if (inet_pton(AF_INET6, answer.data.UTF8String, &address) != 1) {
                return NO;
            }
            [data appendBytes:&address length:sizeof(address)];
            return YES;
        }
        case IPDNSTypeCNAME:
        case IPDNSTypeNS:
        case IPDNSTypePTR:
            return [self appendDomainName:answer.data toData:data nameOffsets:nameOffsets];
        case IPDNSTypeTXT: {
            NSData *textData = [answer.data dataUsingEncoding:NSUTF8StringEncoding];
            if (textData.length > UINT8_MAX) {
                return NO;
            }
            uint8_t textLength = (uint8_t)textData.length;
            [data appendBytes:&textLength length:1];
            [data appendData:textData];
            return YES;
        }
        case IPDNSTypeMX: {
            NSRange separator = [answer.data rangeOfCharacterFromSet:[NSCharacterSet whitespaceCharacterSet]];
            if (separator.location == NSNotFound) {
                return NO;
            }
            uint16_t preference = (uint16_t)[[answer.data substringToIndex:separator.location] integerValue];
            NSString *exchange = [[answer.data substringFromIndex:NSMaxRange(separator)]
                                  stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            IPDNSAppendUInt16(data, preference);
            return [self appendDomainName:exchange toData:data nameOffsets:nameOffsets];
        }
        default: {
            NSData *recordData = answer.rawData ?: [answer.data dataUsingEncoding:NSUTF8StringEncoding];
            [data appendData:recordData ?: [NSData data]];
            return YES;
        }
    }
}

- (BOOL)appendDomainName:(NSString *)domainName
                   toData:(NSMutableData *)data
              nameOffsets:(NSMutableDictionary<NSString *, NSNumber *> *)nameOffsets {
    NSString *normalizedName = [self normalizedDomainName:domainName];
    if (normalizedName == nil) {
        return NO;
    }
    if (normalizedName.length == 0) {
        uint8_t root = 0;
        [data appendBytes:&root length:1];
        return YES;
    }

    NSArray<NSString *> *labels = [normalizedName componentsSeparatedByString:@"."];
    for (NSUInteger index = 0; index < labels.count; index++) {
        NSString *suffix = [[labels subarrayWithRange:NSMakeRange(index, labels.count - index)] componentsJoinedByString:@"."];
        NSNumber *knownOffset = nameOffsets[suffix];
        if (knownOffset != nil && knownOffset.unsignedIntegerValue <= 0x3FFF) {
            IPDNSAppendUInt16(data, (uint16_t)(0xC000 | knownOffset.unsignedIntegerValue));
            return YES;
        }

        if (data.length <= 0x3FFF) {
            nameOffsets[suffix] = @(data.length);
        }
        NSData *labelData = [labels[index] dataUsingEncoding:NSUTF8StringEncoding];
        if (labelData.length == 0 || labelData.length > 63) {
            return NO;
        }
        uint8_t labelLength = (uint8_t)labelData.length;
        [data appendBytes:&labelLength length:1];
        [data appendData:labelData];
    }

    uint8_t terminator = 0;
    [data appendBytes:&terminator length:1];
    return YES;
}

- (nullable NSString *)normalizedDomainName:(NSString *)domainName {
    if (domainName == nil) {
        return nil;
    }
    NSString *name = [domainName stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    while (name.length > 0 && [name hasSuffix:@"."]) {
        name = [name substringToIndex:name.length - 1];
    }
    if (name.length == 0) {
        return @"";
    }

    NSUInteger encodedLength = 1;
    for (NSString *label in [name componentsSeparatedByString:@"."]) {
        NSUInteger labelLength = [label lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (labelLength == 0 || labelLength > 63) {
            return nil;
        }
        encodedLength += 1 + labelLength;
    }
    return encodedLength <= 255 ? name : nil;
}

#pragma mark - Parsing

- (BOOL)parse:(NSError **)error {
    if (self.rawData.length < kIPDNSHeaderLength) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:IPErrorDomainName
                                         code:IPErrorCodeFormatError
                                     userInfo:@{NSLocalizedDescriptionKey: @"DNS message is shorter than its header"}];
        }
        return NO;
    }

    const uint8_t *bytes = self.rawData.bytes;
    IPDNSHeader *header = [[IPDNSHeader alloc] init];
    header.xid = IPDNSReadUInt16(bytes);
    uint16_t flags = IPDNSReadUInt16(bytes + 2);
    header.qrType = (DNSMessageType)((flags >> 15) & 0x01);
    header.opType = (DNSOperationCodeType)((flags >> 11) & 0x0F);
    header.authoritativeAnswer = ((flags >> 10) & 0x01) != 0;
    header.truncation = ((flags >> 9) & 0x01) != 0;
    header.recursionDesired = ((flags >> 8) & 0x01) != 0;
    header.recursionAvailable = ((flags >> 7) & 0x01) != 0;
    header.reservedZone = ((flags >> 6) & 0x01) != 0;
    header.responseCodeType = (DNSResponseCodeType)(flags & 0x0F);
    header.questionCount = IPDNSReadUInt16(bytes + 4);
    header.answerRecordCount = IPDNSReadUInt16(bytes + 6);
    header.authorityRecordCount = IPDNSReadUInt16(bytes + 8);
    header.additionalRecordCount = IPDNSReadUInt16(bytes + 10);
    self.dnsHeader = header;

    NSUInteger offset = kIPDNSHeaderLength;
    for (NSInteger index = 0; index < header.questionCount; index++) {
        NSUInteger consumed = 0;
        NSString *name = [self decodedDomainNameAtOffset:offset consumedLength:&consumed];
        if (name == nil || offset + consumed + 4 > self.rawData.length) {
            return [self setFormatError:error description:@"DNS question is truncated"];
        }
        offset += consumed;
        uint16_t type = IPDNSReadUInt16(bytes + offset);
        uint16_t dnsClass = IPDNSReadUInt16(bytes + offset + 2);
        offset += 4;

        if (index == 0) {
            IPDNSQuery *query = [[IPDNSQuery alloc] init];
            query.domainName = name.length == 0 ? @"." : [name stringByAppendingString:@"."];
            query.dnsType = (IPDNSType)type;
            query.dnsClass = (IPDNSClass)dnsClass;
            self.dnsQuery = query;
        }
    }

    NSMutableArray<IPDNSAnswer *> *answers = [NSMutableArray array];
    for (NSInteger index = 0; index < header.answerRecordCount; index++) {
        NSUInteger consumed = 0;
        NSString *name = [self decodedDomainNameAtOffset:offset consumedLength:&consumed];
        if (name == nil || offset + consumed + 10 > self.rawData.length) {
            return [self setFormatError:error description:@"DNS answer is truncated"];
        }
        offset += consumed;

        IPDNSAnswer *answer = [[IPDNSAnswer alloc] init];
        answer.domainName = name;
        answer.dnsType = (IPDNSType)IPDNSReadUInt16(bytes + offset);
        answer.dnsClass = (IPDNSClass)IPDNSReadUInt16(bytes + offset + 2);
        answer.ttl = IPDNSReadUInt32(bytes + offset + 4);
        answer.dataLength = IPDNSReadUInt16(bytes + offset + 8);
        offset += 10;

        if (offset + answer.dataLength > self.rawData.length) {
            return [self setFormatError:error description:@"DNS answer data is truncated"];
        }
        answer.rawData = [self.rawData subdataWithRange:NSMakeRange(offset, answer.dataLength)];
        [self decodeRecordDataForAnswer:answer atOffset:offset];
        offset += answer.dataLength;
        [answers addObject:answer];
    }
    self.dnsAnswers = [answers copy];
    return YES;
}

- (void)decodeRecordDataForAnswer:(IPDNSAnswer *)answer atOffset:(NSUInteger)offset {
    const uint8_t *bytes = self.rawData.bytes;
    switch (answer.dnsType) {
        case IPDNSTypeA: {
            if (answer.dataLength != sizeof(struct in_addr)) {
                return;
            }
            char address[INET_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET, bytes + offset, address, sizeof(address)) != NULL) {
                answer.data = [NSString stringWithUTF8String:address];
            }
            break;
        }
        case IPDNSTypeAAAA: {
            if (answer.dataLength != sizeof(struct in6_addr)) {
                return;
            }
            char address[INET6_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET6, bytes + offset, address, sizeof(address)) != NULL) {
                answer.data = [NSString stringWithUTF8String:address];
            }
            break;
        }
        case IPDNSTypeCNAME:
        case IPDNSTypeNS:
        case IPDNSTypePTR:
            answer.data = [self decodedDomainNameAtOffset:offset consumedLength:NULL];
            break;
        case IPDNSTypeTXT: {
            if (answer.dataLength == 0) {
                answer.data = @"";
                break;
            }
            uint8_t textLength = bytes[offset];
            if ((NSUInteger)textLength + 1 <= answer.dataLength) {
                answer.data = [[NSString alloc] initWithBytes:bytes + offset + 1
                                                      length:textLength
                                                    encoding:NSUTF8StringEncoding];
            }
            break;
        }
        case IPDNSTypeMX: {
            if (answer.dataLength < 3) {
                return;
            }
            uint16_t preference = IPDNSReadUInt16(bytes + offset);
            NSString *exchange = [self decodedDomainNameAtOffset:offset + 2 consumedLength:NULL];
            if (exchange != nil) {
                answer.data = [NSString stringWithFormat:@"%u %@", preference, exchange];
            }
            break;
        }
        default:
            answer.data = [[NSString alloc] initWithData:answer.rawData encoding:NSUTF8StringEncoding];
            break;
    }
}

- (nullable NSString *)decodedDomainNameAtOffset:(NSUInteger)offset
                                   consumedLength:(nullable NSUInteger *)consumedLength {
    if (offset >= self.rawData.length) {
        return nil;
    }

    const uint8_t *bytes = self.rawData.bytes;
    NSUInteger cursor = offset;
    NSUInteger consumed = 0;
    NSUInteger jumps = 0;
    BOOL jumped = NO;
    NSMutableArray<NSString *> *labels = [NSMutableArray array];

    while (cursor < self.rawData.length && jumps <= self.rawData.length) {
        uint8_t length = bytes[cursor];
        if ((length & 0xC0) == 0xC0) {
            if (cursor + 1 >= self.rawData.length) {
                return nil;
            }
            NSUInteger pointer = ((NSUInteger)(length & 0x3F) << 8) | bytes[cursor + 1];
            if (pointer >= self.rawData.length) {
                return nil;
            }
            if (!jumped) {
                consumed += 2;
            }
            cursor = pointer;
            jumped = YES;
            jumps++;
            continue;
        }
        if ((length & 0xC0) != 0) {
            return nil;
        }

        cursor++;
        if (!jumped) {
            consumed++;
        }
        if (length == 0) {
            if (consumedLength != NULL) {
                *consumedLength = consumed;
            }
            return [labels componentsJoinedByString:@"."];
        }
        if (length > 63 || cursor + length > self.rawData.length) {
            return nil;
        }

        NSString *label = [[NSString alloc] initWithBytes:bytes + cursor
                                                   length:length
                                                 encoding:NSUTF8StringEncoding];
        if (label == nil) {
            return nil;
        }
        [labels addObject:label];
        cursor += length;
        if (!jumped) {
            consumed += length;
        }
        jumps++;
    }
    return nil;
}

- (BOOL)setFormatError:(NSError **)error description:(NSString *)description {
    if (error != NULL) {
        *error = [NSError errorWithDomain:IPErrorDomainName
                                     code:IPErrorCodeFormatError
                                 userInfo:@{NSLocalizedDescriptionKey: description}];
    }
    return NO;
}

#pragma mark - Compatibility helper

- (NSData *)compressName:(NSString *)domainName {
    NSMutableData *data = [NSMutableData data];
    if (![self appendDomainName:domainName toData:data nameOffsets:[NSMutableDictionary dictionary]]) {
        return [NSData data];
    }
    return [data copy];
}

@end
