//
//  IPTCPSegment.h
//  INetworkPacketParser
//
//  Created by smallyou on 2019/3/12.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface IPTCPHeader: NSObject

/**
 port number
 */
@property (nonatomic, assign) NSInteger sourcePort;
@property (nonatomic, assign) NSInteger destPort;

@property (nonatomic, assign) NSInteger seqNumber;
@property (nonatomic, assign) NSInteger ackNumber;


/**
 Specifies the size of the TCP header in byte
 */
@property (nonatomic, assign) NSInteger dataOffset;


/**
 unused
 */
@property (nonatomic, assign) NSInteger reserved;
@property (nonatomic, assign) BOOL NS;

/**
 flags
 */
@property (nonatomic, assign) BOOL CWR;
@property (nonatomic, assign) BOOL ECE;
@property (nonatomic, assign) BOOL URG;
@property (nonatomic, assign) BOOL ACK;
@property (nonatomic, assign) BOOL PSH;
@property (nonatomic, assign) BOOL RST;
@property (nonatomic, assign) BOOL SYN;
@property (nonatomic, assign) BOOL FIN;

@property (nonatomic, assign) NSInteger windowSize;
@property (nonatomic, assign) NSInteger checksum;
@property (nonatomic, assign) NSInteger urgentPointer;

@end

@interface IPTCPSegment : NSObject

@property (nonatomic, strong, readonly) IPTCPHeader *header;
/** TCP options. Empty for a standard 20-byte header. */
@property (nonatomic, strong, readonly) NSData *options;
/** Arbitrary application-layer data carried by the segment. */
@property (nonatomic, strong, readonly) NSData *payload;

- (instancetype)initWithRawData:(NSData *)rawData;
- (instancetype)initWithHeader:(IPTCPHeader *)header payload:(NSData *)payload;
- (instancetype)initWithHeader:(IPTCPHeader *)header
                        options:(NSData *)options
                        payload:(NSData *)payload;

- (void)updateHeader:(IPTCPHeader *)header;
- (void)updateOptions:(NSData *)options;
- (void)updatePayload:(NSData *)payload;

/** Serializes the header, options and payload to network byte order. */
- (NSData *)toRawData;

@end

NS_ASSUME_NONNULL_END
