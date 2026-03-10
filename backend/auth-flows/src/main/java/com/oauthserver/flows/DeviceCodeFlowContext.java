package com.oauthserver.flows;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;

/** The authorization is the CONSUMED one returned by the store, not the one that was read a
 *  few lines earlier — holding the read copy here would make it far too easy for a later step
 *  to act on a device code that a concurrent poll had already claimed. */
record DeviceCodeFlowContext(Client client, DeviceAuthorization authorization) {
}
