/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "ohos.multimodalAwareness.behaviorAwareness.impl.h"
#include <accesstoken_kit.h>
#include <ipc_skeleton.h>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>
#include "behavior_awareness_callback_taihe.h"
#include "behavior_awareness_manager.h"
#include "devicestatus_define.h"
#include "parameters.h"

namespace ANI::MultimodalAwareness {
using namespace OHOS;
using namespace OHOS::Msdp::DeviceStatus;
using namespace taihe;
using namespace ohos::multimodalAwareness::behaviorAwareness;
using namespace OHOS::Msdp::DeviceStatus::BehaviorAwareness;
namespace BA = OHOS::Msdp::DeviceStatus::BehaviorAwareness;

std::mutex g_mtx;
std::map<std::string, sptr<BehaviorAwarenessCallbackTaihe>> g_callbacks;

bool CheckCallerIsSystemApp()
{
    auto callerToken = IPCSkeleton::GetCallingTokenID();
    auto tokenType = Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    if (tokenType == Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE ||
        tokenType == Security::AccessToken::ATokenTypeEnum::TOKEN_SHELL) {
        return true;
    }
    auto fullTokenId = IPCSkeleton::GetCallingFullTokenID();
    return Security::AccessToken::AccessTokenKit::IsSystemAppByFullTokenID(fullTokenId);
}

bool CheckDeviceType()
{
    std::string deviceType = OHOS::system::GetParameter(
        BA::DEVICE_TYPE_PARA_NAME, "");
    return deviceType == BA::SUPPORTED_DEVICE_TYPE;
}

void ThrowBehaviorAwarenessErr(int32_t errCode, const std::string &printMsg)
{
    FI_HILOGE("printMsg:%{public}s, errCode:%{public}d", printMsg.c_str(), errCode);
    auto msg = BA::GetErrMsg(errCode);
    if (msg.empty()) {
        FI_HILOGE("errCode:%{public}d is invalid", errCode);
        taihe::set_business_error(BA::SERVICE_EXCEPTION, "Service exception.");
        return;
    }
    taihe::set_business_error(errCode, msg.c_str());
}

static int32_t ConvertPatternType(const std::string &ptStr)
{
    namespace BA = OHOS::Msdp::DeviceStatus::BehaviorAwareness;
    if (ptStr == "timePattern") {
        return static_cast<int32_t>(BA::PatternType::TIME_PATTERN);
    }
    if (ptStr == "locationPattern") {
        return static_cast<int32_t>(BA::PatternType::LOCATION_PATTERN);
    }
    if (ptStr == "eventPattern") {
        return static_cast<int32_t>(BA::PatternType::EVENT_PATTERN);
    }
    return -1;
}

[[maybe_unused]] static bool ParsePatternTypes(
    const ohos::multimodalAwareness::behaviorAwareness::SubscribeInfo &info, BA::SubscribeOptions &nativeOptions)
{
    if (!info.patternTypes.has_value()) {
        return true;
    }
    auto &pts = info.patternTypes.value();
    if (pts.empty()) {
        ThrowBehaviorAwarenessErr(BA::PARAM_EXCEPTION, "patternTypes must not be empty");
        return false;
    }
    std::set<int32_t> seen;
    for (auto pt : pts) {
        std::string ptStr(static_cast<const char*>(pt));
        int32_t ptVal = ConvertPatternType(ptStr);
        if (ptVal < 0) {
            ThrowBehaviorAwarenessErr(BA::PARAM_EXCEPTION, "invalid patternType");
            return false;
        }
        if (seen.count(ptVal) > 0) {
            ThrowBehaviorAwarenessErr(BA::PARAM_EXCEPTION, "duplicate patternType");
            return false;
        }
        seen.insert(ptVal);
        nativeOptions.patternTypes.push_back(ptVal);
    }
    return true;
}

#ifdef DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE
[[maybe_unused]] static void OnPerceptionImpl(
    ohos::multimodalAwareness::behaviorAwareness::SubscribeInfo info,
    callback_view<void(ohos::multimodalAwareness::behaviorAwareness::PerceptionEvent const &)> callback)
{
    FI_HILOGI("OnPerception: onPerception entry");
    if (!CheckCallerIsSystemApp()) {
        FI_HILOGE("OnPerception: non-system app");
        ThrowBehaviorAwarenessErr(BA::COMMON_NOT_SYSTEM_APP, "non-system app");
        return;
    }
    if (!CheckDeviceType()) {
        FI_HILOGE("OnPerception: device not support");
        ThrowBehaviorAwarenessErr(BA::DEVICE_NOT_SUPPORT, "device not support");
        return;
    }
    BA::SubscribeOptions nativeOptions;
    std::string domainStr(static_cast<const char*>(info.domain));
    if (domainStr == "habitAwareness") {
        nativeOptions.domain = BA::PerceptionDomain::HABIT_AWARENESS;
    } else {
        ThrowBehaviorAwarenessErr(BA::PARAM_EXCEPTION, "invalid domain");
        return;
    }
    if (!ParsePatternTypes(info, nativeOptions)) {
        return;
    }
    auto callbackPtr = std::make_shared<taihe::callback<
        void(ohos::multimodalAwareness::behaviorAwareness::PerceptionEvent const &)>>(callback);
    auto newCallback = new (std::nothrow) BehaviorAwarenessCallbackTaihe(callbackPtr);
    if (newCallback == nullptr) {
        ThrowBehaviorAwarenessErr(BA::SERVICE_EXCEPTION, "failed to create callback");
        return;
    }
    int32_t errNum = BehaviorAwarenessManager::GetInstance().SubscribePerception(nativeOptions, newCallback);
    if (errNum != RET_OK) {
        ThrowBehaviorAwarenessErr(errNum, "subscribe failed");
        return;
    }
    std::string key = BA::BuildSubscriptionKey(nativeOptions);
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        g_callbacks[key] = newCallback;
    }
    FI_HILOGI("OnPerception: success, key:%{public}s", key.c_str());
}
#endif // DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE

void OnPerception(ohos::multimodalAwareness::behaviorAwareness::SubscribeInfo info,
    callback_view<void(ohos::multimodalAwareness::behaviorAwareness::PerceptionEvent const &)> callback)
{
#if !defined(DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE) || defined(DEVICE_STATUS_PHONE_STANDARD_LITE)
    (void)info;
    (void)callback;
    FI_HILOGE("OnPerception: behavior awareness is not enabled");
    ThrowBehaviorAwarenessErr(BA::DEVICE_NOT_SUPPORT, "device not support");
    return;
#else
    OnPerceptionImpl(info, callback);
#endif
}

[[maybe_unused]] std::vector<std::pair<std::string, sptr<BehaviorAwarenessCallbackTaihe>>> CollectMatchingTaihe(
    const taihe::callback_view<void(ohos::multimodalAwareness::behaviorAwareness::PerceptionEvent const &)> &userCb)
{
    std::vector<std::pair<std::string, sptr<BehaviorAwarenessCallbackTaihe>>> matches;
    std::lock_guard<std::mutex> lk(g_mtx);
    for (auto &item : g_callbacks) {
        if (item.second != nullptr && item.second->Matches(userCb)) {
            matches.emplace_back(item.first, item.second);
        }
    }
    return matches;
}

#ifdef DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE
[[maybe_unused]] static void OffPerceptionImpl(
    optional_view<callback<void(ohos::multimodalAwareness::behaviorAwareness::PerceptionEvent const &)>> callback)
{
    FI_HILOGI("OffPerception: offPerception entry");
    if (!CheckCallerIsSystemApp()) {
        FI_HILOGE("OffPerception: non-system app");
        ThrowBehaviorAwarenessErr(BA::COMMON_NOT_SYSTEM_APP, "non-system app");
        return;
    }
    if (!CheckDeviceType()) {
        FI_HILOGE("OffPerception: device not support");
        ThrowBehaviorAwarenessErr(BA::DEVICE_NOT_SUPPORT, "device not support");
        return;
    }
    if (!callback.has_value()) {
        int32_t errNum = BehaviorAwarenessManager::GetInstance().UnsubscribePerception(nullptr);
        if (errNum != RET_OK) {
            ThrowBehaviorAwarenessErr(errNum, "unsubscribe failed");
            return;
        }
        std::lock_guard<std::mutex> lk(g_mtx);
        g_callbacks.clear();
        FI_HILOGI("OffPerception: all subscriptions removed");
        return;
    }
    auto userCb = callback.value();
    auto matches = CollectMatchingTaihe(userCb);
    if (matches.empty()) {
        ThrowBehaviorAwarenessErr(BA::UNSUBSCRIBE_EXCEPTION, "no active subscription");
        return;
    }
    int32_t lastErr = RET_OK;
    for (auto &m : matches) {
        int32_t err = BehaviorAwarenessManager::GetInstance().UnsubscribePerception(m.second);
        if (err != RET_OK) {
            lastErr = err;
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        for (auto &m : matches) {
            g_callbacks.erase(m.first);
        }
    }
    if (lastErr != RET_OK) {
        ThrowBehaviorAwarenessErr(lastErr, "unsubscribe failed");
        return;
    }
    FI_HILOGI("OffPerception: removed %{public}zu subscription(s)", matches.size());
}
#endif // DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE

void OffPerception(
    optional_view<callback<void(ohos::multimodalAwareness::behaviorAwareness::PerceptionEvent const &)>> callback)
{
#if !defined(DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE) || defined(DEVICE_STATUS_PHONE_STANDARD_LITE)
    (void)callback;
    FI_HILOGE("OffPerception: behavior awareness is not enabled");
    ThrowBehaviorAwarenessErr(BA::DEVICE_NOT_SUPPORT, "device not support");
    return;
#else
    OffPerceptionImpl(callback);
#endif
}

#ifdef DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE
[[maybe_unused]] static void SubmitFeedbackImpl(
    ohos::multimodalAwareness::behaviorAwareness::FeedbackData feedback)
{
    FI_HILOGI("SubmitFeedback: submitFeedback entry");
    if (!CheckCallerIsSystemApp()) {
        FI_HILOGE("SubmitFeedback: non-system app");
        ThrowBehaviorAwarenessErr(BA::COMMON_NOT_SYSTEM_APP, "non-system app");
        return;
    }
    if (!CheckDeviceType()) {
        FI_HILOGE("SubmitFeedback: device not support");
        ThrowBehaviorAwarenessErr(BA::DEVICE_NOT_SUPPORT, "device not support");
        return;
    }
    BA::FeedbackData nativeFeedback;
    nativeFeedback.perceptionEventId = std::string(feedback.perceptionEventId.c_str());
    nativeFeedback.feedbackType = static_cast<BA::FeedbackType>(
        static_cast<int32_t>(feedback.feedbackType));
    nativeFeedback.feedbackTime = feedback.feedbackTime;
    int32_t errNum = BehaviorAwarenessManager::GetInstance().SubmitFeedback(nativeFeedback);
    if (errNum != RET_OK) {
        ThrowBehaviorAwarenessErr(errNum, "submitFeedback failed");
    }
}
#endif // DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE

void SubmitFeedback(ohos::multimodalAwareness::behaviorAwareness::FeedbackData feedback)
{
#if !defined(DEVICE_STATUS_BEHAVIOR_AWARENESS_ENABLE) || defined(DEVICE_STATUS_PHONE_STANDARD_LITE)
    (void)feedback;
    FI_HILOGE("SubmitFeedback: behavior awareness is not enabled");
    ThrowBehaviorAwarenessErr(BA::DEVICE_NOT_SUPPORT, "device not support");
    return;
#else
    SubmitFeedbackImpl(feedback);
#endif
}
} // namespace ANI::MultimodalAwareness

// Since these macros are auto-generate, lint will cause false positive.
// NOLINTBEGIN
TH_EXPORT_CPP_API_OnPerception(ANI::MultimodalAwareness::OnPerception);
TH_EXPORT_CPP_API_OffPerception(ANI::MultimodalAwareness::OffPerception);
TH_EXPORT_CPP_API_SubmitFeedback(ANI::MultimodalAwareness::SubmitFeedback);
// NOLINTEND
