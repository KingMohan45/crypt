// Opt-in macOS Contacts lookup by normalized email address.
// NEVER prompts at startup: blood_crypt_contacts_status and blood_crypt_contacts_lookup
// never request access; only blood_crypt_contacts_ask triggers the OS dialog (when the
// person explicitly turns on Contact pictures in Settings).
#import <Contacts/Contacts.h>
#import <Foundation/Foundation.h>
#include <stdint.h>
#include <string.h>

extern uint64_t blood_ui_post_event(uint64_t host, uint64_t kind, uint64_t mods, int64_t a, int64_t b);

// Returns: 0 = not_determined, 1 = restricted, 2 = denied, 3 = authorized, 4 = limited.
uint64_t blood_crypt_contacts_status(void) {
    @autoreleasepool {
        CNAuthorizationStatus st = [CNContactStore authorizationStatusForEntityType:CNEntityTypeContacts];
        switch (st) {
            case CNAuthorizationStatusNotDetermined: return 0;
            case CNAuthorizationStatusRestricted: return 1;
            case CNAuthorizationStatusDenied: return 2;
            case CNAuthorizationStatusAuthorized: return 3;
            default:
                // macOS 15 CNAuthorizationStatusLimited has raw value 4.
                if ((NSInteger)st == 4) return 4;
                return 2;
        }
    }
}

// Requests Contacts access once, posting `event` to `host` when the person answers.
// Guards against missing NSContactsUsageDescription (macOS aborts on request without it).
uint64_t blood_crypt_contacts_ask(uint64_t host, uint64_t event) {
    @autoreleasepool {
        if (blood_crypt_contacts_status() != 0) return 0;
        NSBundle *bundle = NSBundle.mainBundle;
        if (![bundle.bundlePath.pathExtension isEqualToString:@"app"]) return 0;
        id usage = bundle.infoDictionary[@"NSContactsUsageDescription"];
        if (![usage isKindOfClass:NSString.class] || ((NSString *)usage).length == 0) return 0;
        CNContactStore *store = [[CNContactStore alloc] init];
        if (!store) return 0;
        [store requestAccessForEntityType:CNEntityTypeContacts completionHandler:^(BOOL granted, NSError *error) {
            (void)error;
            (void)store;
            if (host) {
                blood_ui_post_event(host, event, 0, granted ? 1 : 0, 0);
            }
        }];
        return 1;
    }
}

static NSString *formatContactName(CNContact *contact) {
    NSString *given = contact.givenName ?: @"";
    NSString *family = contact.familyName ?: @"";
    NSString *joined = nil;
    if (given.length && family.length) {
        joined = [NSString stringWithFormat:@"%@ %@", given, family];
    } else if (given.length) {
        joined = given;
    } else if (family.length) {
        joined = family;
    } else if (contact.organizationName.length) {
        joined = contact.organizationName;
    } else if (contact.nickname.length) {
        joined = contact.nickname;
    }
    return joined ? [joined stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] : @"";
}

// Looks up a contact matching `email` (trimmed, case-insensitive). Never prompts.
// Returns ((uint64_t)name_len << 32) | (uint64_t)img_len, or 0 if unauthorized/not found.
uint64_t blood_crypt_contacts_lookup(const uint8_t *email, uint64_t email_len,
                                     uint8_t *name_out, uint64_t name_cap,
                                     uint8_t *img_out, uint64_t img_cap) {
    if (!email || email_len == 0 || email_len > 320) return 0;
    @autoreleasepool {
        uint64_t status = blood_crypt_contacts_status();
        if (status != 3 && status != 4) return 0;
        NSString *raw = [[NSString alloc] initWithBytes:email length:(NSUInteger)email_len encoding:NSUTF8StringEncoding];
        if (!raw) return 0;
        NSString *addr = [raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
        if (addr.length == 0 || ![addr containsString:@"@"]) return 0;

        CNContactStore *store = [[CNContactStore alloc] init];
        if (!store) return 0;
        NSPredicate *pred = [CNContact predicateForContactsMatchingEmailAddress:addr];
        if (!pred) return 0;
        NSArray<id<CNKeyDescriptor>> *keys = @[
            CNContactGivenNameKey,
            CNContactFamilyNameKey,
            CNContactOrganizationNameKey,
            CNContactNicknameKey,
            CNContactThumbnailImageDataKey,
            CNContactImageDataAvailableKey,
        ];
        NSError *error = nil;
        NSArray<CNContact *> *found = [store unifiedContactsMatchingPredicate:pred keysToFetch:keys error:&error];
        if (!found || found.count == 0) return 0;

        NSString *bestName = @"";
        NSData *bestImg = nil;
        for (CNContact *c in found) {
            if (bestName.length == 0) {
                NSString *n = formatContactName(c);
                if (n.length > 0) bestName = n;
            }
            if (!bestImg && c.imageDataAvailable && c.thumbnailImageData.length > 0) {
                bestImg = c.thumbnailImageData;
            }
            if (bestName.length > 0 && bestImg != nil) break;
        }

        uint64_t nlen = 0;
        if (bestName.length > 0 && name_out && name_cap > 0) {
            NSData *nd = [bestName dataUsingEncoding:NSUTF8StringEncoding];
            if (nd.length > 0 && nd.length <= name_cap && nd.length <= 0xFFFFFFFFu) {
                [nd getBytes:name_out length:nd.length];
                nlen = (uint64_t)nd.length;
            }
        }
        uint64_t ilen = 0;
        if (bestImg && img_out && img_cap > 0 && bestImg.length <= img_cap && bestImg.length <= 0xFFFFFFFFu) {
            [bestImg getBytes:img_out length:bestImg.length];
            ilen = (uint64_t)bestImg.length;
        }
        return (nlen << 32) | ilen;
    }
}

static NSString *vcardEscape(NSString *s) {
    if (!s || s.length == 0) return @"";
    NSMutableString *m = [s mutableCopy];
    [m replaceOccurrencesOfString:@"\\" withString:@"\\\\" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"," withString:@"\\," options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@";" withString:@"\\;" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\r" withString:@"" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\n" withString:@"\\n" options:0 range:NSMakeRange(0, m.length)];
    return m;
}

static NSString *normPhoneDigits(NSString *s) {
    if (!s) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:s.length];
    BOOL sawDigit = NO;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c == '+' && !sawDigit && out.length == 0) {
            [out appendString:@"+"];
        } else if (c >= '0' && c <= '9') {
            sawDigit = YES;
            [out appendFormat:@"%C", c];
        }
    }
    return sawDigit ? out : @"";
}

// Dumps authorized Apple Contacts as vCard 4.0 UTF-8 bytes into `out`. Never prompts.
// Deliberately omits CNContactNoteKey (which requires a restricted macOS entitlement).
uint64_t blood_crypt_contacts_dump(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return 0;
    @autoreleasepool {
        uint64_t status = blood_crypt_contacts_status();
        if (status != 3 && status != 4) return 0;
        @try {
            CNContactStore *store = [[CNContactStore alloc] init];
            if (!store) return 0;
            NSArray<id<CNKeyDescriptor>> *keys = @[
                CNContactIdentifierKey,
                CNContactGivenNameKey,
                CNContactFamilyNameKey,
                CNContactOrganizationNameKey,
                CNContactNicknameKey,
                CNContactEmailAddressesKey,
                CNContactPhoneNumbersKey,
            ];
            CNContactFetchRequest *req = [[CNContactFetchRequest alloc] initWithKeysToFetch:keys];
            NSMutableData *buf = [NSMutableData data];
            NSError *error = nil;
            [store enumerateContactsWithFetchRequest:req error:&error usingBlock:^(CNContact *c, BOOL *stop) {
                NSString *name = formatContactName(c);
                NSString *email = c.emailAddresses.count > 0 ? (c.emailAddresses.firstObject.value ?: @"") : @"";
                NSString *phone = c.phoneNumbers.count > 0 ? (c.phoneNumbers.firstObject.value.stringValue ?: @"") : @"";
                NSString *org = c.organizationName ?: @"";
                if (name.length == 0 && email.length == 0 && phone.length == 0) return;
                NSString *fn = name.length ? name : (email.length ? email : phone);
                NSMutableString *card = [NSMutableString string];
                [card appendString:@"BEGIN:VCARD\r\nVERSION:4.0\r\n"];
                if (c.identifier.length) [card appendFormat:@"UID:macos:%@\r\n", vcardEscape(c.identifier)];
                [card appendFormat:@"FN:%@\r\n", vcardEscape(fn)];
                [card appendFormat:@"N:%@;%@;;;\r\n", vcardEscape(c.familyName ?: @""), vcardEscape(c.givenName ?: @"")];
                if (email.length) [card appendFormat:@"EMAIL:%@\r\n", vcardEscape(email)];
                if (phone.length) [card appendFormat:@"TEL:%@\r\n", vcardEscape(phone)];
                if (org.length) [card appendFormat:@"ORG:%@\r\n", vcardEscape(org)];
                [card appendString:@"END:VCARD\r\n"];
                NSData *d = [card dataUsingEncoding:NSUTF8StringEncoding];
                if (!d) return;
                if (buf.length + d.length > cap) {
                    *stop = YES;
                    return;
                }
                [buf appendData:d];
            }];
            if (buf.length == 0 || buf.length > cap) return 0;
            memcpy(out, buf.bytes, buf.length);
            return (uint64_t)buf.length;
        } @catch (NSException *ex) {
            (void)ex;
            return 0;
        }
    }
}

// Adds or updates a contact in Apple Contacts when fully authorized (status == 3). Never prompts.
// Returns 1 if added, 2 if updated, 0 if unauthorized or failed.
uint64_t blood_crypt_contacts_save(const uint8_t *name_p, uint64_t name_len,
                                   const uint8_t *email_p, uint64_t email_len,
                                   const uint8_t *phone_p, uint64_t phone_len,
                                   const uint8_t *org_p, uint64_t org_len) {
    @autoreleasepool {
        if (blood_crypt_contacts_status() != 3) return 0;
        @try {
            NSString *name = (name_p && name_len) ? [[NSString alloc] initWithBytes:name_p length:(NSUInteger)name_len encoding:NSUTF8StringEncoding] : @"";
            NSString *email = (email_p && email_len) ? [[NSString alloc] initWithBytes:email_p length:(NSUInteger)email_len encoding:NSUTF8StringEncoding] : @"";
            NSString *phone = (phone_p && phone_len) ? [[NSString alloc] initWithBytes:phone_p length:(NSUInteger)phone_len encoding:NSUTF8StringEncoding] : @"";
            NSString *org = (org_p && org_len) ? [[NSString alloc] initWithBytes:org_p length:(NSUInteger)org_len encoding:NSUTF8StringEncoding] : @"";
            name = [name ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            email = [email ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
            phone = [phone ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            org = [org ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if (name.length == 0 && email.length == 0 && phone.length == 0) return 0;

            CNContactStore *store = [[CNContactStore alloc] init];
            if (!store) return 0;
            NSArray<id<CNKeyDescriptor>> *keys = @[
                CNContactGivenNameKey, CNContactFamilyNameKey, CNContactOrganizationNameKey,
                CNContactEmailAddressesKey, CNContactPhoneNumbersKey,
            ];
            CNContact *existing = nil;
            NSError *error = nil;
            if (email.length && [email containsString:@"@"]) {
                NSPredicate *pred = [CNContact predicateForContactsMatchingEmailAddress:email];
                NSArray<CNContact *> *found = pred ? [store unifiedContactsMatchingPredicate:pred keysToFetch:keys error:&error] : nil;
                if (found.count > 0) existing = found.firstObject;
            }
            if (!existing && phone.length) {
                CNPhoneNumber *pn = [CNPhoneNumber phoneNumberWithStringValue:phone];
                NSPredicate *pred = pn ? [CNContact predicateForContactsMatchingPhoneNumber:pn] : nil;
                NSArray<CNContact *> *found = pred ? [store unifiedContactsMatchingPredicate:pred keysToFetch:keys error:&error] : nil;
                if (found.count > 0) existing = found.firstObject;
            }

            CNMutableContact *mc = existing ? [existing mutableCopy] : [[CNMutableContact alloc] init];
            if (name.length && (mc.givenName.length == 0 && mc.familyName.length == 0)) {
                NSRange sp = [name rangeOfString:@" " options:NSBackwardsSearch];
                if (sp.location != NSNotFound && sp.location > 0 && sp.location + 1 < name.length) {
                    mc.givenName = [name substringToIndex:sp.location];
                    mc.familyName = [name substringFromIndex:sp.location + 1];
                } else {
                    mc.givenName = name;
                }
            }
            if (org.length && mc.organizationName.length == 0) mc.organizationName = org;
            if (email.length) {
                BOOL has = NO;
                for (CNLabeledValue<NSString *> *ev in mc.emailAddresses) {
                    if ([ev.value.lowercaseString isEqualToString:email]) { has = YES; break; }
                }
                if (!has) {
                    NSMutableArray *arr = [mc.emailAddresses mutableCopy];
                    [arr addObject:[CNLabeledValue labeledValueWithLabel:CNLabelOther value:email]];
                    mc.emailAddresses = arr;
                }
            }
            if (phone.length) {
                NSString *want = normPhoneDigits(phone);
                BOOL has = NO;
                for (CNLabeledValue<CNPhoneNumber *> *pv in mc.phoneNumbers) {
                    if (want.length && [normPhoneDigits(pv.value.stringValue) isEqualToString:want]) { has = YES; break; }
                }
                if (!has) {
                    NSMutableArray *arr = [mc.phoneNumbers mutableCopy];
                    [arr addObject:[CNLabeledValue labeledValueWithLabel:CNLabelOther value:[CNPhoneNumber phoneNumberWithStringValue:phone]]];
                    mc.phoneNumbers = arr;
                }
            }
            CNSaveRequest *save = [[CNSaveRequest alloc] init];
            if (existing) [save updateContact:mc];
            else [save addContact:mc toContainerWithIdentifier:nil];
            error = nil;
            if (![store executeSaveRequest:save error:&error]) return 0;
            return existing ? 2 : 1;
        } @catch (NSException *ex) {
            (void)ex;
            return 0;
        }
    }
}
