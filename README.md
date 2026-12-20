# Companion Device Auth

## Introduction

**Companion device authentication** authenticates a user based on a companion device that the user holds. The authentication flow is shown below:

**Figure 1** Companion device authentication flow
<p>
  <img src="./figures/authentication_flow.png" alt="Companion device authentication flow" style="zoom:65%;" />
</p>

Prerequisite: the device owner has added the specified device as their companion device on the host device.

**Companion device authentication flow**:
-  The companion device passes authentication, confirming that the current user is the device owner.
-  The host device confirms that the operation is initiated by the device owner.

**Table 1** Companion device authentication phases

| Phase | Authentication method | Description | Risk
| ------ | ----- |----- | ------ |
| Companion device addition | Establishing a trusted relationship between devices | The companion device and the host device must have a trusted relationship explicitly established by the user. On the one hand, this proves that both devices belong to the same owner; on the other hand, the trusted relationship can be used to securely exchange companion device authentication packets between the two devices during the authentication phase | If no trusted relationship exists between the two devices, the companion device confirming the owner's identity does not prove that the user is also the owner of the host device |
| Companion device authentication | The companion device verifies the user identity | Before entering the authenticated state, the companion device must first verify the identity of its current holder. For example, a watch must be unlocked after being worn before it can be used to authenticate and unlock the user's phone | If the companion device does not verify the user identity before entering the trusted state, anyone who picks up the companion device can impersonate the device owner |
| Companion device authentication | Proving that the operation is initiated by the device owner | Method 1 (the host device confirms the owner is nearby): for example, the phone uses the watch's wear detection plus ranging between the phone and the watch to prove that the watch wearer is the owner and is near the phone | If the operation is not confirmed to be initiated by the device owner, an attacker could perform unnoticed authentication via the companion device outside the owner's sight and perform unauthorized operations on the authenticating device |
| Companion device authentication | Proving that the operation is initiated by the device owner | Method 2 (the companion device confirms that the user approves the operation): for example, 1. ask the user to perform an immediate identity authentication on the companion device, such as entering a password on a security key; 2. the owner taps confirm on the companion device that is already in the authenticated state, such as confirming operation details on an already-unlocked watch | If the operation is not confirmed to be initiated by the device owner, an attacker could perform unnoticed authentication via the companion device outside the owner's sight and perform unauthorized operations on the authenticating device |

Companion device authentication is a user authenticator supported by OpenHarmony. Following the resource registration interfaces defined by the unified user authentication framework, it registers the companion device authentication resources with the framework, and completes trusted device registration, deletion, and authentication as invoked by the framework.

**Companion device authentication architecture**:

**Figure 2** Companion device authentication architecture
<p>
<img src="figures/companion_device_auth_architecture.png" alt="Companion device authentication architecture" style="zoom:65%;" />
</p>

During companion device addition, the host device and the companion device exchange their authentication-related information. This credential is mainly used to protect the security of information exchanged between the host device and the companion device during the authentication phase. Therefore, both sides need to store and use the credential inside a trusted execution environment.

OpenHarmony provides a pure-software implementation of companion device authentication for developers to try out the feature. The pure-software implementation does not include secure storage of companion device authentication information.

### Application Scenarios

**Scenario 1**: a watch serves as the companion device, enabling unnoticed user authentication and unlocking of a phone/PC

**Scenario 2**: a PC serves as the companion device of a phone; after the user is authenticated locally on the PC via face/fingerprint, the PC can unlock and mirror the phone screen, avoiding repeated switching between devices in distributed scenarios

**Scenario 3**: a watch serves as the companion device of a phone, performing two-factor fusion authentication with the phone's face authentication to improve the security of phone face authentication

## Directory Structure
```
//base/useriam/companion_device_auth
├── common                                  # Common headers
├── figures                                 # Documentation figures
├── frameworks                              # Interface frameworks
│   ├── ets/ani                             # ETS/ArkUI Native interface implementation
│   ├── js/napi                             # JS/NAPI interface implementation
│   └── native                              # Native interfaces
│       ├── client                          # C++ client library (IPC proxy)
│       └── ipc                             # IPC communication interfaces (IDL)
├── interface                               # Inner API public header files
├── param                                   # System parameter configuration
├── sa_profile                              # System service startup configuration files
├── services                                # Service implementation
│   ├── common                              # Service common headers
│   ├── companion                           # Companion device registration management
│   ├── cross_device_channels/soft_bus      # SoftBus cross-device channel implementation
│   ├── cross_device_comm                   # Cross-device communication infrastructure (channels, routing, device status)
│   ├── cross_device_interaction            # Cross-device business request handling (split by interaction type)
│   ├── event_bus                           # Event bus
│   ├── external_adapters                   # Platform adapters (security commands, file storage, accounts, system parameters, etc.)
│   │   └── security_command_adapter/rust   # Rust implementation of the security command adapter
│   ├── fwk_comm                            # UserIAM framework integration (authenticator registration)
│   ├── host_binding                        # Host device binding management
│   ├── misc                                # Miscellaneous attributes/parameters
│   ├── request                             # Request lifecycle management
│   ├── security_agent                      # Security agent layer (C++ side, bridged to Rust via cxx)
│   ├── service_entry                       # Service entry (SystemAbility)
│   ├── singleton                           # Singleton managers
│   └── utils                               # Utilities (timers, task runners, etc.)
└── test                                    # Test code
    ├── fake                                # Test doubles (timers, SoftBus, system parameters, etc.)
    ├── fuzztest                            # Fuzz test cases
    ├── moduletest                          # Module test cases
    └── unittest                            # Unit test cases
```

## Interfaces

**Table 2** Companion device management interfaces

| Interface  | Description                             |
| ------ | -------------------------------- |
| getStatusMonitor(localUserId: int): StatusMonitor | Obtains the device status monitor for the specified user space |
| registerDeviceSelectCallback(callback: DeviceSelectCallback): void | Registers a device selection callback to provide customized device selection logic |
| unregisterDeviceSelectCallback(): void | Deregisters the currently registered device selection callback |
| updateEnabledBusinessIds(templateId: Uint8Array, enabledBusinessIds: int[]): Promise<void> | Updates the list of enabled business IDs for the specified template. The new scope takes effect after the returned Promise is resolved |
| registerPasscodePromptCallback(callback: PasscodePromptCallback): void | Registers a passcode prompt callback, which prompts the user for and submits a passcode during companion device authentication |
| unregisterPasscodePromptCallback(): void | Deregisters the currently registered passcode prompt callback |
| StatusMonitor.getTemplateStatus(): Promise<TemplateStatus[]> | Obtains information about the companion devices that have been added |
| StatusMonitor.onTemplateChange(callback: TemplateStatusCallback): void | Subscribes to status changes of the companion devices that have been added |
| StatusMonitor.offTemplateChange(callback?: TemplateStatusCallback): void | Unsubscribes from status changes of the companion devices that have been added |
| StatusMonitor.onAvailableDeviceChange(callback: AvailableDeviceStatusCallback): void | Subscribes to status changes of online, addable companion devices |
| StatusMonitor.offAvailableDeviceChange(callback?: AvailableDeviceStatusCallback): void | Unsubscribes from status changes of online, addable devices. This is mainly for wearable devices with wear detection, such as watches and earphones, which can continuously authenticate the user identity |
| StatusMonitor.onContinuousAuthChange(param: ContinuousAuthParam, callback: ContinuousAuthStatusCallback): void | Subscribes to the continuous user authentication status of companion devices |
| StatusMonitor.offContinuousAuthChange(callback?: ContinuousAuthStatusCallback): void | Unsubscribes from the continuous user authentication status of companion devices |

## How to Develop
- The interfaces defined in services/singleton/inc/security_agent/security_agent.h must be implemented in as secure an environment as possible to ensure the security of the companion device authentication result.
- The companion device management UI must be implemented.

## Related Repositories

**[useriam_user_auth_framework](https://gitcode.com/openharmony/useriam_user_auth_framework)**

**[useriam_pin_auth](https://gitcode.com/openharmony/useriam_pin_auth)**

**[useriam_face_auth](https://gitcode.com/openharmony/useriam_face_auth)**

**[useriam_fingerprint_auth](https://gitcode.com/openharmony/useriam_fingerprint_auth)**
