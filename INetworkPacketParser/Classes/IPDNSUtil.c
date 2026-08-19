//
//  IPDNSUtil.c
//  INetworkPacketParser
//
//  Created by admin on 2019/3/13.
//

#include "IPDNSUtil.h"

uint8_t compress_label(const char *domain_label_origin, uint8_t length, uint8_t **compresslabel) {
    if (domain_label_origin == NULL || compresslabel == NULL || length == 0 || length > 63) {
        return 0;
    }

    uint8_t *label = (uint8_t *)malloc((size_t)length + 1);
    if (label == NULL) {
        *compresslabel = NULL;
        return 0;
    }
    label[0] = length;
    memcpy(label + 1, domain_label_origin, length);
    *compresslabel = label;
    return (uint8_t)(length + 1);
}

uint8_t compress_domain(const char *domain_name_origin, uint8_t length, uint8_t **compresslabel) {
    if (domain_name_origin == NULL || compresslabel == NULL || length == 0) {
        return 0;
    }

    uint8_t *result = (uint8_t *)calloc((size_t)length + 2, 1);
    if (result == NULL) {
        *compresslabel = NULL;
        return 0;
    }

    size_t inputOffset = 0;
    size_t outputOffset = 0;
    while (inputOffset < length) {
        size_t labelStart = inputOffset;
        while (inputOffset < length && domain_name_origin[inputOffset] != '.') {
            inputOffset++;
        }
        size_t labelLength = inputOffset - labelStart;
        if (labelLength == 0 || labelLength > 63) {
            free(result);
            *compresslabel = NULL;
            return 0;
        }
        result[outputOffset++] = (uint8_t)labelLength;
        memcpy(result + outputOffset, domain_name_origin + labelStart, labelLength);
        outputOffset += labelLength;

        if (inputOffset < length && domain_name_origin[inputOffset] == '.') {
            inputOffset++;
        }
    }

    result[outputOffset++] = 0;
    if (outputOffset > UINT8_MAX) {
        free(result);
        *compresslabel = NULL;
        return 0;
    }
    *compresslabel = result;
    return (uint8_t)outputOffset;
}
