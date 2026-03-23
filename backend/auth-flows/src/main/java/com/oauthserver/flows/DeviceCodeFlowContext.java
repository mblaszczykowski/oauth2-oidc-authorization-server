package com.oauthserver.flows;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;

record DeviceCodeFlowContext(Client client, DeviceAuthorization authorization) {}
