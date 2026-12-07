/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef CAR_AWARENESS_MGR_NAPI_H
#define CAR_AWARENESS_MGR_NAPI_H

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>

#include "napi/native_api.h"
#include "napi/native_node_api.h"

#include "fi_log.h"
#include <nlohmann/json.hpp>

namespace OHOS {
namespace Msdp {
namespace {
    // CarAwareness 能力集Type
    constexpr int32_t INVALID_CAP_TYPE = -1;
    constexpr int32_t TYPE_SPATIAL_MOTION = 101;
    constexpr int32_t TYPE_REALTIME_WEATHER = 102;
    constexpr int32_t TYPE_REFUELING = 103;
    constexpr int32_t TYPE_MULTI_SPATIAL_MOTION = 104;

    constexpr int32_t SYSTEM_API_TYPES_START = 200;
    constexpr int32_t TYPE_SPATIAL_POINT = 201;
    constexpr int32_t TYPE_SPATIAL_GESTURE = 202;
    constexpr int32_t TYPE_CAR_STATUS = 203;
    constexpr int32_t TYPE_HABIT_RECOMMENDATION = 204;
    constexpr int32_t TYPE_SPATIAL_DRAW = 205;
    constexpr int32_t TYPE_GESTURE_CLOSEDOOR = 206;
    constexpr int32_t TYPE_OCCUPANT_SENSE = 207;
    constexpr int32_t TYPE_DANGEROUS_BEHAVIOR = 208;
    constexpr int32_t TYPE_OCCUPANT_BODYSHAPE = 209;
}

struct CarAwarenessListener {
    std::set<napi_ref> onRefSets;
};

using TriggerFunc = std::function<void(napi_value handler, const std::string&)>;
class CarAwarenessMgrNapi {
public:
    CarAwarenessMgrNapi(napi_env env, napi_value thisVar);
    CarAwarenessMgrNapi() = default;
    virtual ~CarAwarenessMgrNapi();

#ifdef CAR_AWARENESS_ENABLE
    bool AddCallbackEx(int32_t eventType, napi_value listenerHandler, bool isNewHandler);
    bool RemoveAllCallbackEx(int32_t eventType);
    bool RemoveCallbackEx(int32_t eventType, napi_value listenerHandler);
    bool HasCapListener(int32_t eventType);

    void TriggerEvent(int32_t type, const std::string &data);

protected:
    bool InsertRefEx(std::shared_ptr<CarAwarenessListener> listener,
        const napi_value &handler, bool &isNewHandler);
    bool IsSameValue(const napi_env &env,
        const napi_value &newHandler, const napi_value &existHandler);

private:
    enum class SpatialMotionCheckResult {
        VALID,
        MISSING_FIELD,
        TYPE_ERROR
    };
    void ConvertWeatherInfo(napi_value handler, const std::string &data);
    void ConvertSpatialMotionInfo(napi_value handler, const std::string &data);
    void ConvertMultiSpatialMotionInfo(napi_value handler, const std::string &data);
    SpatialMotionCheckResult CheckSpatialMotionBase(const nlohmann::json &motionInfo);
    napi_value ConvertSpatialMotionItem(const nlohmann::json &motionInfo);
    void ConvertRefulingInfo(napi_value handler, const std::string &data);
    void ConvertSysAwareInfo(napi_value handler, const std::string &data);
#endif // CAR_AWARENESS_ENABLE

protected:
    napi_env env_;
    napi_ref thisVarRef_;
    std::mutex listenersMutex_;
    std::map<int32_t, std::shared_ptr<CarAwarenessListener>> listenerMap_;
    std::unordered_map<int32_t, TriggerFunc> triggerMap_;
};
} // namespace Msdp
} // namespace OHOS

#endif // CAR_AWARENESS_MGR_NAPI_H