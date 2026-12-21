/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "motion_napi_error.h"

#include "fi_log.h"

#undef LOG_TAG
#define LOG_TAG "DeviceMotionNapiError"

namespace OHOS {
namespace Msdp {
napi_value CreateMotionNapiError(const napi_env &env, int32_t errorCode, const std::string &errorMsg)
{
    napi_value businessError = nullptr;
    napi_value code = nullptr;
    napi_value msg = nullptr;
    MSDP_CALL(napi_create_int32(env, errorCode, &code));
    MSDP_CALL(napi_create_string_utf8(env, errorMsg.c_str(), NAPI_AUTO_LENGTH, &msg));
    napi_create_error(env, nullptr, msg, &businessError);
    napi_set_named_property(env, businessError, "code", code);
    return businessError;
}

std::optional<std::string> GetMotionErrMsg(int32_t errorCode)
{
    auto iter = ERROR_MESSAGES.find(errorCode);
    if (iter != ERROR_MESSAGES.end()) {
        return iter->second;
    }
    FI_HILOGE("Error, messages not found");
    return std::nullopt;
}

void ThrowMotionErr(const napi_env &env, int32_t errorCode, const std::string &printMsg)
{
    FI_HILOGE("printMsg:%{public}s, errorCode:%{public}d", printMsg.c_str(), errorCode);
    std::optional<std::string> msg = (errorCode == PARAM_EXCEPTION ?
        std::optional<std::string>(MotionError::PARAMETER_PREFIX + printMsg) : GetMotionErrMsg(errorCode));
    if (!msg) {
        FI_HILOGE("errorCode:%{public}d is invalid", errorCode);
        return;
    }
    napi_value error = CreateMotionNapiError(env, errorCode, msg.value());
    napi_throw(env, error);
}

const char *GetNapiTypeName(const napi_env &env, const napi_value &value)
{
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, value, &type) != napi_ok) {
        FI_HILOGE("napi_typeof fail");
        return "unknown";
    }
    static const std::map<napi_valuetype, const char *> typeNames = {
        { napi_undefined, "undefined" },
        { napi_null, "null" },
        { napi_boolean, "boolean" },
        { napi_number, "number" },
        { napi_string, "string" },
        { napi_symbol, "symbol" },
        { napi_object, "object" },
        { napi_function, "function" },
        { napi_external, "external" },
        { napi_bigint, "bigint" },
    };
    auto iter = typeNames.find(type);
    return iter != typeNames.end() ? iter->second : "unknown";
}
} // namespace Msdp
} // namespae OHOS
