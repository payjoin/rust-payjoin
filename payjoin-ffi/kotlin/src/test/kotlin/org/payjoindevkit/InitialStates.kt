package org.payjoindevkit

fun InitialReceiver.initialized(): Initialized = (this as InitialReceiver.Initialized).inner

fun InitialSender.withReplyKey(): WithReplyKey = (this as InitialSender.WithReplyKey).inner
